"""Exercise real BusyBox test adapters and phase ownership with loopback-only peers."""

import hashlib
import importlib.util
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "requirements/service-builds/busybox"
PREPARED_HASH = "f1ad7bc467b8ba57c34bfa8816e68d773e4e66d8952103a9197c8bd5c3d91fa9"
# Literal from the authenticated upstream date/date-timezone, after Alpine's UTC0 -> UTC preparation.
# Keeping this fixture inline makes these tests independent of downloads and local proof directories.
PREPARED_DATE = b"""# FEATURE: CONFIG_FEATURE_TIMEZONE

# 'Z' is UTC
dt=$(TZ=UTC busybox date -d '1999-1-2 3:4:5Z')
dt=$(echo "$dt" | cut -b1-19)
test x"$dt" = x"Sat Jan  2 03:04:05"

# '+0600' is six hours ahead of UTC
dt=$(TZ=UTC busybox date -d '1999-1-2 3:4:5 +0600')
dt=$(echo "$dt" | cut -b1-19)
test x"$dt" = x"Fri Jan  1 21:04:05"

# '-0600' is six hours behind UTC
dt=$(TZ=UTC busybox date -d '1999-1-2 3:4:5 -0600')
dt=$(echo "$dt" | cut -b1-19)
test x"$dt" = x"Sat Jan  2 09:04:05"

# before dst is switched on
dt=$(TZ=GMT0BST,M3.5.0/1,M10.5.0/2 busybox date -d '2021-03-28 00:59:59 +0000')
test x"$dt" = x"Sun Mar 28 00:59:59 GMT 2021"

# after dst is switched on
dt=$(TZ=GMT0BST,M3.5.0/1,M10.5.0/2 busybox date -d '2021-03-28 01:00:01 +0000')
test x"$dt" = x"Sun Mar 28 02:00:01 BST 2021"

# before dst is switched off
dt=$(TZ=GMT0BST,M3.5.0/1,M10.5.0/2 busybox date -d '2021-10-31 00:00:01 +0000')
test x"$dt" = x"Sun Oct 31 01:00:01 BST 2021"

# after dst is switched off: back to 01:00:01 but with different TZ
dt=$(TZ=GMT0BST,M3.5.0/1,M10.5.0/2 busybox date -d '2021-10-31 01:00:01 +0000')
test x"$dt" = x"Sun Oct 31 01:00:01 GMT 2021"
"""
REQUEST = b"GET http://www.google.com/ HTTP/1.1\r\nHost: www.google.com\r\n\r\n"
PHASE_GROUPS = [
    ["--installed"],
    ["set_source_date", "validate", "builddeps", "clean", "fetch", "unpack", "prepare"],
    ["mkusers", "build"],
    ["check"],
    ["rootpkg", "index", "clean"],
]
SHELL_PREFIX = """set -eu
set -o pipefail
export LC_ALL=C LANG=C SOURCE_DATE_EPOCH=1797524148
. ./functions.sh
"""


@pytest.fixture(scope="module")
def bash():
    executable = "C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else shutil.which("bash")
    if not executable or not Path(executable).is_file():
        pytest.skip("Bash unavailable for actual BusyBox check helpers")
    probe = subprocess.run([executable, "--noprofile", "--norc", "-c", "command -v perl"],
                           capture_output=True, text=True, timeout=5)
    assert not probe.stderr, probe.stderr
    if probe.returncode:
        pytest.skip("Perl unavailable for actual BusyBox check fixture")
    return executable


@pytest.fixture
def harness(tmp_path, bash):
    text = (HELPERS / "build.sh").read_text(encoding="utf-8")
    # Source only definitions, never top-level mode/architecture/package operations.
    functions = text[text.index("prepare_signing_key() {\n"):text.index("\nnative_arch=$(apk --print-arch)")]
    (tmp_path / "functions.sh").write_text(functions + "\n", encoding="utf-8", newline="\n")
    assert len(PREPARED_DATE) == 1133
    assert hashlib.sha256(PREPARED_DATE).hexdigest() == PREPARED_HASH
    env = {**os.environ}
    for name in ("BASH_ENV", "ENV"):
        env.pop(name, None)

    def command(script, extra_env=None):
        return ([bash, "--noprofile", "--norc", "-c", SHELL_PREFIX + script],
                {**env, **(extra_env or {})})

    def run(script, extra_env=None, timeout=15):
        args, process_env = command(script, extra_env)
        return subprocess.run(args, cwd=tmp_path, env=process_env, capture_output=True, text=True, timeout=timeout)

    return tmp_path, command, run


def test_date_adapter_requires_exact_preimage_and_preserves_mode_and_numeric_dst_suffix(harness):
    directory, _, run = harness
    target = directory / "date-timezone"
    target.write_bytes(PREPARED_DATE)
    target.chmod(0o751)
    before_mode = stat.S_IMODE(target.stat().st_mode)
    result = run('adapt_date_test "$PWD/date-timezone"')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert stat.S_IMODE(target.stat().st_mode) == before_mode
    suffix = PREPARED_DATE[PREPARED_DATE.index(b"# '+0600'"):]
    assert target.read_bytes().endswith(suffix)
    assert target.read_bytes().count(suffix) == 1
    assert target.read_bytes() != PREPARED_DATE
    adapted = target.read_bytes()
    second = run('adapt_date_test "$PWD/date-timezone"')
    assert second.returncode != 0
    assert target.read_bytes() == adapted


@pytest.mark.parametrize("mutation", ["same-size", "truncated", "appended", "missing", "directory", "symlink"])
def test_date_adapter_refuses_unreviewed_or_linked_preimage_without_writing(harness, mutation):
    directory, _, run = harness
    target = directory / "date-timezone"
    original = directory / "original"
    original.write_bytes(PREPARED_DATE)
    if mutation == "directory":
        target.mkdir()
    elif mutation == "symlink":
        try:
            target.symlink_to(original)
        except OSError as error:
            pytest.skip(f"Native symlinks unavailable: {error}")
    elif mutation != "missing":
        content = {"same-size": PREPARED_DATE.replace(b"1999", b"1998", 1),
                   "truncated": PREPARED_DATE[:-1], "appended": PREPARED_DATE + b"\n"}[mutation]
        target.write_bytes(content)
    before = target.read_bytes() if target.is_file() else None
    result = run('adapt_date_test "$PWD/date-timezone"')
    assert result.returncode != 0, (result.stdout, result.stderr)
    assert original.read_bytes() == PREPARED_DATE
    if before is not None:
        assert target.read_bytes() == before
    assert not list(directory.glob("date-timezone.*"))


@pytest.mark.parametrize("behavior", ["expected", "accept-z", "wrong-status", "stdout", "stderr", "numeric"])
def test_adapted_date_script_enforces_z_rejection_and_numeric_success(harness, behavior):
    directory, _, run = harness
    (directory / "date-timezone").write_bytes(PREPARED_DATE)
    shims = directory / "shims"
    shims.mkdir()
    stub = """#!/bin/sh
test "$1 $2" = 'date -d' || exit 98
printf '%s\\n' "$3" >> "$CHECK_DATE_TRACE"
case "$3" in
  '1999-1-2 3:4:5Z')
    case "$CHECK_DATE_BEHAVIOR" in
      accept-z) printf 'Sat Jan  2 03:04:05 UTC 1999\\n'; exit 0 ;;
      stdout) printf 'unexpected output\\n' ;;
    esac
    if test "$CHECK_DATE_BEHAVIOR" = stderr; then
      printf 'wrong diagnostic\\n' >&2
    else
      printf "%s\\n" "date: invalid date '1999-1-2 3:4:5Z'" >&2
    fi
    test "$CHECK_DATE_BEHAVIOR" != wrong-status || exit 2
    exit 1 ;;
  '1999-1-2 3:4:5 +0000')
    test "$CHECK_DATE_BEHAVIOR" != numeric || exit 1
    printf 'Sat Jan  2 03:04:05 UTC 1999\\n' ;;
  '1999-1-2 3:4:5 +0600') printf 'Fri Jan  1 21:04:05 UTC 1999\\n' ;;
  '1999-1-2 3:4:5 -0600') printf 'Sat Jan  2 09:04:05 UTC 1999\\n' ;;
  '2021-03-28 00:59:59 +0000') printf 'Sun Mar 28 00:59:59 GMT 2021\\n' ;;
  '2021-03-28 01:00:01 +0000') printf 'Sun Mar 28 02:00:01 BST 2021\\n' ;;
  '2021-10-31 00:00:01 +0000') printf 'Sun Oct 31 01:00:01 BST 2021\\n' ;;
  '2021-10-31 01:00:01 +0000') printf 'Sun Oct 31 01:00:01 GMT 2021\\n' ;;
  *) exit 99 ;;
esac
"""
    (shims / "busybox").write_text(stub, encoding="utf-8", newline="\n")
    (shims / "busybox").chmod(0o755)
    result = run('adapt_date_test "$PWD/date-timezone"\n'
                 'export PATH="$PWD/shims:$PATH" CHECK_DATE_TRACE="$PWD/date-trace"\n'
                 '"$BASH" -e ./date-timezone', {"CHECK_DATE_BEHAVIOR": behavior})
    assert (result.returncode == 0) == (behavior == "expected"), (result.stdout, result.stderr)
    calls = (directory / "date-trace").read_text(encoding="utf-8").splitlines()
    assert calls[0] == "1999-1-2 3:4:5Z"
    if behavior == "expected":
        assert calls == ["1999-1-2 3:4:5Z", "1999-1-2 3:4:5 +0000", "1999-1-2 3:4:5 +0600",
                         "1999-1-2 3:4:5 -0600", "2021-03-28 00:59:59 +0000", "2021-03-28 01:00:01 +0000",
                         "2021-10-31 00:00:01 +0000", "2021-10-31 01:00:01 +0000"]
        assert not list(directory.glob("date-timezone.*"))


def wait_file(path, process, timeout=5):
    deadline = time.monotonic() + timeout
    while not path.is_file():
        assert process.poll() is None, process.communicate()
        assert time.monotonic() < deadline, f"Fixture did not create {path.name}"
        time.sleep(0.02)


@contextmanager
def proxy(harness):
    directory, command, _ = harness
    args, env = command('write_check_proxy "$PWD/proxy.pl"\n'
                        'exec perl "$PWD/proxy.pl" "$PWD/ready" "$PWD/finish" "$PWD/count"')
    process = subprocess.Popen(args, cwd=directory, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_file(directory / "ready", process)
        port = int((directory / "ready").read_text(encoding="ascii"))
        assert 0 < port <= 65535
        yield process, port
    finally:
        if process.poll() is None:
            process.terminate()
        process.communicate(timeout=5)


def exchange(port, request=REQUEST):
    response = bytearray()
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        try:
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            while block := client.recv(4096):
                response.extend(block)
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            pass
    return bytes(response)


def assert_rejected(process, directory):
    stdout, stderr = process.communicate(timeout=5)
    assert process.returncode != 0
    assert stdout == ""
    assert stderr == "BusyBox check fixture rejected request\n"
    assert not (directory / "count").exists()


def test_actual_proxy_requires_four_requests_and_returns_fixed_28_byte_body(harness):
    directory, _, _ = harness
    with proxy(harness) as (process, port):
        bodies = []
        for _ in range(4):
            response = exchange(port)
            headers, body = response.split(b"\r\n\r\n", 1)
            assert headers.split(b"\r\n")[0] == b"HTTP/1.1 200 OK"
            assert b"Content-Length: 28" in headers.split(b"\r\n")
            assert b"Connection: close" in headers.split(b"\r\n")
            assert len(body) == 28
            bodies.append(body)
        assert len(set(bodies)) == 1
        assert process.poll() is None
        assert not (directory / "count").exists()
        (directory / "finish").touch()
        assert process.communicate(timeout=5) == ("", "")
        assert process.returncode == 0
        assert (directory / "count").read_bytes() == b"4\n"


@pytest.mark.parametrize("wire_request", [
    REQUEST.replace(b"GET ", b"POST ", 1),
    REQUEST.replace(b"http://www.google.com/", b"http://www.google.com/private"),
    REQUEST.replace(b"http://www.google.com/", b"http://other.invalid/"),
    REQUEST.replace(b"Host: www.google.com", b"Host: secret.invalid"),
    REQUEST.replace(b"Host: www.google.com\r\n", b""),
    REQUEST.replace(b"Host: www.google.com\r\n", b"Host: www.google.com\r\nHost: www.google.com\r\n"),
    REQUEST.replace(b"HTTP/1.1", b"HTTP/1.0"),
    REQUEST.replace(b"\r\n\r\n", b"\r\nMalformed secret\r\n\r\n"),
    REQUEST.replace(b"\r\n\r\n", b"\r\nTransfer-Encoding: chunked\r\n\r\n"),
    REQUEST.replace(b"\r\n\r\n", b"\r\nContent-Length: 1\r\n\r\n"),
    REQUEST[:-1],
    REQUEST[:-2] + b"X-Fill: " + b"s" * 8192 + b"\r\n\r\n",
], ids=["method", "path", "uri-host", "host", "missing-host", "duplicate-host", "version", "malformed",
        "transfer-encoding", "body", "truncated", "oversized"])
def test_actual_proxy_refuses_outside_request_contract_with_generic_diagnostic(harness, wire_request):
    directory, _, _ = harness
    with proxy(harness) as (process, port):
        assert exchange(port, wire_request) == b""
        assert_rejected(process, directory)


@pytest.mark.parametrize("requests", [0, 3, 5])
def test_actual_proxy_rejects_short_or_fifth_request(harness, requests):
    directory, _, _ = harness
    with proxy(harness) as (process, port):
        for index in range(requests):
            response = exchange(port)
            assert bool(response) == (index < 4)
        if requests < 4:
            (directory / "finish").touch()
        assert_rejected(process, directory)


def test_actual_proxy_caps_complete_headers_at_8192_bytes(harness):
    directory, _, _ = harness
    prefix = REQUEST[:-2] + b"X-Fill: "
    boundary = prefix + b"a" * (8192 - len(prefix) - 4) + b"\r\n\r\n"
    assert len(boundary) == 8192
    with proxy(harness) as (process, port):
        assert exchange(port, boundary).startswith(b"HTTP/1.1 200 OK\r\n")
        assert exchange(port, boundary.replace(b"a\r\n\r\n", b"aa\r\n\r\n")) == b""
        assert_rejected(process, directory)


def test_actual_proxy_request_deadline_is_absolute_under_continuing_input(harness):
    directory, _, _ = harness
    with proxy(harness) as (process, port):
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
            while process.poll() is None and time.monotonic() - started < 13:
                try:
                    client.sendall(b"G")
                except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
                    break
                time.sleep(0.15)
        assert_rejected(process, directory)
        assert 8 <= time.monotonic() - started < 13


PHASE_MOCK = r'''import json
import os
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

directory = Path(os.environ["CHECK_CONTEXT_DIRECTORY"])
tool, *arguments = sys.argv[1:]
phases = arguments if tool == "abuild-sign" else arguments[2:]
group = "sign" if tool == "abuild-sign" else (
    "source" if phases[0] == "set_source_date" else
    "build" if phases[0] == "mkusers" else "check" if phases[0] == "check" else "package")
record = {"tool": tool, "args": arguments, "cwd": Path.cwd().as_posix(),
          "env": {name: os.environ.get(name) for name in
                  ("LC_ALL", "LANG", "SOURCE_DATE_EPOCH", "http_proxy", "SKIP_INTERNET_TESTS", "no_proxy", "NO_PROXY")}}
with (directory / "calls.jsonl").open("a", encoding="utf-8") as output:
    output.write(json.dumps(record) + "\n")
for phase in phases:
    label = group + ":" + phase
    with (directory / "phases.txt").open("a", encoding="utf-8") as output:
        output.write(label + "\n")
    if os.environ.get("CHECK_CONTEXT_FAIL") == label:
        sys.exit(47)
    if phase == "check":
        (directory / "check-started").touch()
        if os.environ.get("CHECK_CONTEXT_TERM"):
            while True:
                time.sleep(60)
        address = urlsplit(os.environ["http_proxy"])
        assert address.scheme == "http" and address.hostname == "127.0.0.1"
        requests = int(os.environ.get("CHECK_CONTEXT_REQUESTS", "4"))
        for _ in range(requests):
            with socket.create_connection((address.hostname, address.port), timeout=3) as client:
                client.sendall(b"GET http://www.google.com/ HTTP/1.1\r\nHost: www.google.com\r\n\r\n")
                response = b""
                while block := client.recv(4096):
                    response += block
                assert response.endswith(b"hermetic HTTP fixture index\n")
'''


@pytest.fixture
def phases(harness):
    directory, command, run = harness
    source = directory / "recipe/src/busybox-1.37.0/testsuite/date/date-timezone"
    source.parent.mkdir(parents=True)
    source.write_bytes(PREPARED_DATE)
    (directory / "work").mkdir()
    shims = directory / "shims"
    shims.mkdir()
    (directory / "phase_mock.py").write_text(PHASE_MOCK, encoding="utf-8", newline="\n")
    (directory / "grandchild.pl").write_text('''use strict; use warnings;
open(my $pid, '>', $ARGV[0]) or die "grandchild PID failed\\n";
print {$pid} "$$\\n"; close($pid) or die "grandchild PID close failed\\n";
while (1) { select(undef, undef, undef, 60) }
''', encoding="utf-8", newline="\n")
    for tool in ("abuild", "abuild-sign"):
        shim = shims / tool
        shim.write_text('''#!/bin/sh
printf '%s\\n' "$$" >> "$CHECK_CONTEXT_DIRECTORY/command-pids"
if test "${CHECK_CONTEXT_GRANDCHILD-}" = 1 && test "$*" = '-F -d check'; then
  "$CHECK_CONTEXT_REAL_PERL" "$CHECK_CONTEXT_DIRECTORY/grandchild.pl" \
    "$CHECK_CONTEXT_DIRECTORY/grandchild-pid" &
  attempt=0
  while test ! -f "$CHECK_CONTEXT_DIRECTORY/grandchild-pid"; do
    attempt=$((attempt + 1)); test "$attempt" -lt 100 || exit 91
    sleep 0.02
  done
fi
exec "$CHECK_CONTEXT_PYTHON" "$CHECK_CONTEXT_MOCK" '''
                        + tool + ' "$@"\n', encoding="utf-8", newline="\n")
        shim.chmod(0o755)
    perl = shims / "perl"
    perl.write_text('''#!/bin/sh
case "$1" in
  */check-fixture/proxy.pl) printf '%s\\n' "$$" > "$CHECK_CONTEXT_PID" ;;
  */abuild-supervisor.pl) printf '%s\\n' "$$" >> "$CHECK_CONTEXT_DIRECTORY/supervisor-pids" ;;
esac
exec "$CHECK_CONTEXT_REAL_PERL" "$@"
''', encoding="utf-8", newline="\n")
    perl.chmod(0o755)
    setup = '''export CHECK_CONTEXT_REAL_PERL=$(command -v perl)
export CHECK_CONTEXT_DIRECTORY="$PWD" CHECK_CONTEXT_MOCK="$PWD/phase_mock.py"
export CHECK_CONTEXT_PID="$PWD/fixture-pid"
export PATH="$PWD/shims:$PATH"
export SKIP_INTERNET_TESTS=1 no_proxy='*' NO_PROXY='*' http_proxy='http://untrusted.invalid:9'
work=$PWD/work
'''

    def execute(extra_env=None, termination=False):
        script = setup + '''printf '%s\\n' "$$" > "$CHECK_CONTEXT_DIRECTORY/watched-shell-pid"
run_abuild_phases "$PWD/recipe"
test "$PWD" = "$CHECK_CONTEXT_DIRECTORY"
: > "$CHECK_CONTEXT_DIRECTORY/export-reached"
trap -p > "$CHECK_CONTEXT_DIRECTORY/parent-traps"
'''
        script += '''printf '%s|%s|%s|%s|%s|%s|%s\\n' "$LC_ALL" "$LANG" "$SOURCE_DATE_EPOCH" \
  "$SKIP_INTERNET_TESTS" "$no_proxy" "$NO_PROXY" "$http_proxy" > "$CHECK_CONTEXT_DIRECTORY/parent-context"
'''
        env = {"CHECK_CONTEXT_PYTHON": Path(sys.executable).as_posix(), **(extra_env or {})}
        args, process_env = command(script, env)
        process = subprocess.Popen(args, cwd=directory, env=process_env, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)

        def emergency_cleanup():
            # Only on a failed assertion/timeout: stop the exact processes/groups this test recorded.
            run('''for file in command-pids supervisor-pids fixture-pid grandchild-pid; do
  test -f "$file" || continue
  while read -r owned; do
    case "$owned" in ''|*[!0-9]*) exit 92 ;; esac
    if kill -0 "$owned" 2>/dev/null; then
      if test "$file" = command-pids; then kill -KILL -- "-$owned" 2>/dev/null || :; fi
      kill -KILL "$owned" 2>/dev/null || :
    fi
  done < "$file"
done
''')

        try:
            if termination:
                wait_file(directory / "check-started", process, timeout=10)
                # Signal the foreground shell that actually called the helper, with no background function wrapper.
                signaled = run('kill -TERM "$(cat "$PWD/watched-shell-pid")"')
                assert signaled.returncode == 0, (signaled.stdout, signaled.stderr)
            stdout, stderr = process.communicate(timeout=10 if termination else 25)
            result = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
        finally:
            if process.poll() is None:
                emergency_cleanup()
                process.kill()
                process.communicate(timeout=5)
        calls = [json.loads(line) for line in (directory / "calls.jsonl").read_text(encoding="utf-8").splitlines()]
        trace = (directory / "phases.txt").read_text(encoding="utf-8").splitlines()
        # A separate shell checks the actual owned MSYS/POSIX child, as Windows PIDs differ from MSYS PIDs.
        for marker in ("supervisor-pids", "grandchild-pid", "fixture-pid"):
            if not (directory / marker).exists():
                continue
            for owned in (directory / marker).read_text(encoding="ascii").splitlines():
                reaped = run('! kill -0 "$CHECK_CONTEXT_OWNED_PID" 2>/dev/null', {"CHECK_CONTEXT_OWNED_PID": owned})
                if reaped.returncode:
                    emergency_cleanup()
                assert reaped.returncode == 0, (marker, owned, reaped.stdout, reaped.stderr)
        if (directory / "fixture-pid").exists():
            port = int((directory / "work/check-fixture/ready").read_text(encoding="ascii"))
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1)
        return result, calls, trace

    return directory, source, execute


def test_actual_phase_runner_orders_preparation_check_and_packaging_with_scoped_context(phases):
    directory, source, execute = phases
    result, calls, _ = execute()
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert [call["args"] for call in calls] == [PHASE_GROUPS[0], *[["-F", "-d", *group] for group in PHASE_GROUPS[1:]]]
    assert [call["tool"] for call in calls] == ["abuild-sign", "abuild", "abuild", "abuild", "abuild"]
    assert all(Path(call["cwd"]).resolve() == (directory / "recipe").resolve() for call in calls)
    assert source.read_bytes().endswith(PREPARED_DATE[PREPARED_DATE.index(b"# '+0600'"):])
    assert source.read_bytes() != PREPARED_DATE
    for index, call in enumerate(calls):
        context = call["env"]
        assert context["SOURCE_DATE_EPOCH"] == "1797524148"
        assert context["LC_ALL"] == ("C.UTF-8" if index == 3 else "C")
        assert context["LANG"] == ("C.UTF-8" if index == 3 else "C")
        if index != 3:
            assert [context[name] for name in ("SKIP_INTERNET_TESTS", "no_proxy", "NO_PROXY")] == ["1", "*", "*"]
            assert context["http_proxy"] == "http://untrusted.invalid:9"
    check = calls[3]["env"]
    assert check["http_proxy"].startswith("http://127.0.0.1:")
    assert all(check[name] is None for name in ("SKIP_INTERNET_TESTS", "no_proxy", "NO_PROXY"))
    assert (directory / "parent-context").read_text(encoding="utf-8") == (
        "C|C|1797524148|1|*|*|http://untrusted.invalid:9\n")
    assert (directory / "work/check-fixture/count").read_bytes() == b"4\n"
    assert (directory / "export-reached").is_file()
    assert (directory / "parent-traps").read_bytes() == b""


@pytest.mark.parametrize("failure", ["sign:--installed", *["source:" + phase for phase in PHASE_GROUPS[1]],
                                     "build:mkusers", "build:build", "check:check"])
def test_actual_phase_runner_stops_before_packaging_and_reaps_fixture_after_any_earlier_failure(phases, failure):
    directory, _, execute = phases
    result, calls, trace = execute({"CHECK_CONTEXT_FAIL": failure})
    assert result.returncode == 47, (result.stdout, result.stderr)
    assert trace[-1] == failure
    assert not any("rootpkg" in call["args"] for call in calls)
    assert not (directory / "work/check-fixture/count").exists()
    assert not (directory / "export-reached").exists()


@pytest.mark.parametrize("failure", ["package:rootpkg", "package:index", "package:clean"])
def test_actual_phase_runner_stops_final_phases_before_export_after_packaging_failure(phases, failure):
    directory, _, execute = phases
    result, calls, trace = execute({"CHECK_CONTEXT_FAIL": failure})
    assert result.returncode == 47, (result.stdout, result.stderr)
    assert len(calls) == 5
    assert trace[-1] == failure
    assert (directory / "work/check-fixture/count").read_bytes() == b"4\n"
    assert not (directory / "export-reached").exists()


def test_actual_phase_runner_rejects_failed_date_adaptation_before_build(phases):
    _, source, execute = phases
    source.write_bytes(PREPARED_DATE.replace(b"1999", b"1998", 1))
    result, calls, _ = execute()
    assert result.returncode != 0
    assert len(calls) == 2


@pytest.mark.parametrize("requests", [0, 3, 5])
def test_actual_phase_runner_requires_four_observed_requests_before_packaging(phases, requests):
    directory, _, execute = phases
    result, calls, _ = execute({"CHECK_CONTEXT_REQUESTS": str(requests)})
    assert result.returncode != 0, (result.stdout, result.stderr)
    assert not any("rootpkg" in call["args"] for call in calls)
    assert not (directory / "work/check-fixture/count").exists()


def test_actual_phase_runner_reaps_owned_fixture_on_term_without_packaging(phases):
    directory, _, execute = phases
    result, calls, _ = execute({"CHECK_CONTEXT_TERM": "1", "CHECK_CONTEXT_GRANDCHILD": "1"}, termination=True)
    assert result.returncode == 143, (result.stdout, result.stderr)
    assert not any("rootpkg" in call["args"] for call in calls)
    assert (directory / "grandchild-pid").is_file()
    assert not (directory / "export-reached").exists()


@pytest.mark.parametrize("failure", ["", "check:check"])
def test_actual_phase_supervisor_removes_hanging_grandchildren_on_success_and_failure(phases, failure):
    directory, _, execute = phases
    result, calls, _ = execute({"CHECK_CONTEXT_GRANDCHILD": "1", "CHECK_CONTEXT_FAIL": failure})
    assert result.returncode == (47 if failure else 0), (result.stdout, result.stderr)
    assert (directory / "grandchild-pid").is_file()
    assert any("rootpkg" in call["args"] for call in calls) == (not failure)
    assert (directory / "export-reached").exists() == (not failure)


@pytest.mark.parametrize("service", ["postgres", "clickhouse", "frontend"])
@pytest.mark.parametrize("mutation", ["baseline", "absent-timeout", "changed-budget", "extra-phase-timer"])
def test_actual_stage_gate_requires_the_single_outer_900_second_budget(tmp_path, service, mutation):
    spec = importlib.util.spec_from_file_location("check_context_image_pins", ROOT / "scripts/verify-image-pins.py")
    pins = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pins)
    images = json.loads((ROOT / "requirements/images.json").read_text(encoding="utf-8"))
    compiler = images["golang"]["reference"]
    relative = "frontend/Dockerfile" if service == "frontend" else images[service]["dockerfile"]
    directory = "maintenance/busybox" if service == "frontend" else "requirements/service-builds/busybox"
    original = ROOT / relative
    if mutation == "baseline":
        pins._check_busybox_stage(original, directory, compiler)
        return
    command = "timeout 900 sh /busybox-helper/build.sh build /out"
    replacement = {
        "absent-timeout": "sh /busybox-helper/build.sh build /out",
        "changed-budget": "timeout 901 sh /busybox-helper/build.sh build /out",
        "extra-phase-timer": "timeout 30 abuild -F -d check && " + command,
    }[mutation]
    recipe = original.read_text(encoding="utf-8")
    assert recipe.count(command) == 1
    changed = tmp_path / "Dockerfile"
    changed.write_text(recipe.replace(command, replacement), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="BusyBox helper stage must retain its exact context"):
        pins._check_busybox_stage(changed, directory, compiler)
