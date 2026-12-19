"""Trusted Linux test launcher; no stage hooks are part of the production IPC."""

import ctypes
import os
import runpy
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path


class ReadGuard:
    def __init__(self, source, marker):
        self.source, self.marker = source, marker

    def read(self, count=-1):
        self.marker.write_text("stdin-read", encoding="ascii")
        return self.source.read(count)


class InputGuard:
    def __init__(self, source, marker):
        self.source = source
        self.buffer = ReadGuard(source.buffer, marker)

    def __getattr__(self, name):
        return getattr(self.source, name)


def race_supervisor(marker):
    """Adopt/reap only this test's worker after its original parent dies."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # Linux PR_SET_CHILD_SUBREAPER, in this subprocess only.
        raise RuntimeError("Local test subreaper unavailable")
    parent = subprocess.Popen(
        [sys.executable, "-I", "-B", __file__, "0", "race-parent", str(marker)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    worker_pid, worker_fd, status = None, None, None
    cutoff = time.monotonic() + 3
    try:
        while time.monotonic() < cutoff:
            if marker.exists() and marker.with_suffix(".pid").exists():
                worker_pid = int(marker.with_suffix(".pid").read_text(encoding="ascii"))
                worker_fd = os.pidfd_open(worker_pid)
                break
            time.sleep(0.01)
        if worker_fd is None:
            raise RuntimeError("Local test worker did not reach pre-arm stage")
        parent.kill()
        parent.wait(timeout=max(0.01, cutoff - time.monotonic()))
        while time.monotonic() < cutoff:
            waited, observed = os.waitpid(worker_pid, os.WNOHANG)
            if waited:
                status = observed
                break
            time.sleep(0.01)
        if status is None or os.waitstatus_to_exitcode(status) != 78:
            raise RuntimeError("Local pre-arm worker did not refuse changed parent")
        marker.with_suffix(".result").write_text("parent-race-reaped", encoding="ascii")
    finally:
        if parent.poll() is None:
            parent.kill()
        parent.wait(timeout=1)
        if worker_fd is not None:
            if status is None:
                signal.pidfd_send_signal(worker_fd, signal.SIGKILL)
                until = time.monotonic() + 0.5
                while time.monotonic() < until:
                    if os.waitpid(worker_pid, os.WNOHANG)[0]:
                        break
                    time.sleep(0.01)
                else:
                    raise RuntimeError("Local test worker was not reaped")
            os.close(worker_fd)


def main():
    expected, stage, marker_name = sys.argv[1:]
    marker = Path(marker_name)
    if stage == "race-supervisor":
        race_supervisor(marker)
        return
    if stage == "race-parent":
        child = subprocess.Popen(
            [sys.executable, "-I", "-B", __file__, str(os.getpid()), "before-arm", str(marker)],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            marker.with_suffix(".pid").write_text(str(child.pid), encoding="ascii")
            time.sleep(4)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=0.5)
            child.stdin.close()
        return
    if stage in {"dns", "connect", "write"}:
        owner, attribute = {
            "dns": (socket, "getaddrinfo"),
            "connect": (socket.socket, "connect"),
            "write": (socket.socket, "send"),
        }[stage]
        original = getattr(owner, attribute)

        def stall(*args, **kwargs):
            marker.write_text(stage, encoding="ascii")
            time.sleep(60)
            return original(*args, **kwargs)

        setattr(owner, attribute, stall)
    else:
        sys.stdin = InputGuard(sys.stdin, marker.with_suffix(".stdin"))

        def forbid_network(*args, **kwargs):
            marker.with_suffix(".network").write_text("network-call", encoding="ascii")
            raise OSError("Local pre-arm network guard")

        socket.getaddrinfo = forbid_network
        socket.socket.connect = forbid_network
        if stage == "prctl-refused":
            class RefusingPrctl:
                def __call__(self, *args):
                    marker.write_text(stage, encoding="ascii")
                    return -1

            class RefusingLibc:
                prctl = RefusingPrctl()

            ctypes.CDLL = lambda *args, **kwargs: RefusingLibc()
        elif stage == "wrong-parent":
            expected = str(os.getpid())
            marker.write_text(stage, encoding="ascii")
        elif stage == "before-arm":
            marker.write_text(stage, encoding="ascii")
            until = time.monotonic() + 3
            while os.getppid() == int(expected) and time.monotonic() < until:
                time.sleep(0.01)
            if os.getppid() == int(expected):
                raise RuntimeError("Local test parent did not die before arm")
        else:
            raise ValueError("Unknown local test stage")
    sys.argv = ["shadai.utils.bounded_http_worker", expected]
    runpy.run_module("shadai.utils.bounded_http_worker", run_name="__main__", alter_sys=True)


if __name__ == "__main__":
    main()
