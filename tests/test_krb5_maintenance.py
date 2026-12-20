"""Closed krb5 source, native identity and PostgreSQL handoff contracts.

Synthetic graph assertions do not qualify native ARM outputs or upstream checks.
"""

import contextlib
import copy
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
import platform
import re
import shlex
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_service_builds import PINS, edit_manifest
from test_service_builds import service_tree as service_tree

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "requirements/service-builds/krb5"
spec = importlib.util.spec_from_file_location("krb5_source_contract", ROOT / "scripts/component_source.py")
SOURCE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SOURCE)
proof_spec = importlib.util.spec_from_file_location("krb5_physical_proof", ROOT / "scripts/krb5-physical-proof.py")
PROOF = importlib.util.module_from_spec(proof_spec)
proof_spec.loader.exec_module(PROOF)
CANCEL_SIGNALS = (1, 2, 15)  # Linux HUP/INT/TERM; Windows can still collect skipped cases.

# The physical-proof controller binds this literal inventory and the complete
# collected canonical node-ID set to the exact test source. Shared functions
# carry distinct parameterized cases for the named failure families.
PHYSICAL_FAMILIES = {
    "A": ["test_physical_recorded_cancel_registers_launch_before_observation",
          "test_physical_terminal_shell_signal_windows_have_no_publication",
          "test_physical_terminal_switch_preserves_recorded_term_over_later_hup"],
    "B": ["test_physical_atomic_phase_record_waits_for_complete_record"],
    "C": ["test_physical_atomic_phase_record_waits_for_complete_record"],
    "D": ["test_physical_recorded_cancel_at_handshake_and_teardown",
          "test_physical_interrupted_wait_retries_without_resignaling_reaped_leader",
          "test_physical_terminal_prepublication_cancel_never_publishes"],
    "E": ["test_physical_real_flat_controller_cancels_owned_children_and_preserves_unrelated_session",
          "test_physical_lifecycle_readiness_rejects_early_legacy_records",
          "test_physical_fixture_cleanup_faults_preserve_ownership_and_primary_error",
          "test_physical_terminal_first_main_term_dies_before_publication"],
    "F": ["test_physical_real_controller_preserves_phase_status_and_kills_successful_leftover",
          "test_physical_terminal_phase_failure_prevents_exec_and_preserves_seven"],
    "G": ["test_physical_cancel_after_atomic_publish_revokes_only_owned_inode",
          "test_physical_private_finalize_commits_output",
          "test_physical_terminal_frozen_failure_survives_queued_signal_storm",
          "test_physical_terminal_postcommit_notifications_cannot_change_success",
          "test_physical_terminal_diagnostic_pipe_cannot_block_or_replace_status",
          "test_physical_terminal_unavailable_diagnostic_refuses_before_publication"],
    "H": ["test_physical_private_rename_never_replaces_preexisting_output",
          "test_physical_private_rename_refuses_unsafe_metadata",
          "test_physical_private_rename_rejects_noncanonical_arguments"],
    "I": ["test_physical_private_rename_target_created_at_syscall_is_not_replaced"],
    "J": ["test_physical_real_publication_refuses_cross_device_before_any_copy"],
    "K": ["test_physical_private_rename_refuses_symlink_parent_components"],
    "L": ["test_physical_private_rename_refuses_overlapping_namespaces",
          "test_physical_literal_output_rejected_before_work_or_command"],
    "M": ["test_physical_private_rename_cleanup_preserves_unrelated_entry"],
    "N": ["test_physical_private_rename_unavailable_syscall_has_no_fallback"],
    "O": ["test_physical_dangling_signing_leaf_refused_before_any_openssl_or_export"],
}


def test_fixed_native_matrix_and_complete_source_closure():
    manifest = PINS.check_service_builds(ROOT, PINS.inventory(ROOT))
    component = manifest["components"]["krb5"]
    assert component == PINS.KRB5_COMPONENT
    assert component["build_dependencies"] == 102 and component["aports_files"] == 5
    assert component["publisher_check_selection"] == "!check"
    assert component["publisher_check_status"] == "not_selected"
    records = [line.split() for line in (HELPER / "inputs.lock").read_text().splitlines() if not line.startswith("#")]
    assert len(records) == 105 and all(len(row) == 5 for row in records)
    assert len({(row[0], row[3]) for row in records}) == 105
    assert sum(row[3].startswith("dependencies/") for row in records) == 102
    assert sum(row[0] == "amd64" for row in records) == 1
    for architecture in ("x86_64", "aarch64"):
        value, = [item for item in manifest["packages"]["postgres"][architecture] if item["package"] == "krb5-libs"]
        assert value["architecture"] == architecture and value["version"] == "1.22.5-r0"
        if architecture == "aarch64":
            assert value["source_kind"] == "project-rebuild" and "sha256" not in value and "url" not in value
        else:
            assert value["bytes"] == 767566 and value["sha256"] == (
                "3a900c49c9e56dd4350f53cc8bf906b7d92aaa95b7f7467d677329bce8dd01c5")


@pytest.mark.parametrize("mutation", ["selection", "status", "dependency-count", "source-size", "extra-field"])
def test_rehashed_manifest_cannot_invent_source_or_upstream_check_evidence(service_tree, mutation):
    def change(manifest):
        component = manifest["components"]["krb5"]
        if mutation == "selection":
            component["publisher_check_selection"] = "check"
        elif mutation == "status":
            component["publisher_check_status"] = "passed"
        elif mutation == "dependency-count":
            component["build_dependencies"] = True
        elif mutation == "source-size":
            component["upstream_source"]["bytes"] = float(component["upstream_source"]["bytes"])
        else:
            component["upstream_test_passed"] = True
    edit_manifest(service_tree, change)
    with pytest.raises(ValueError, match="krb5"):
        PINS.check_service_builds(service_tree, PINS.inventory(service_tree))


@pytest.mark.parametrize("name", PINS.KRB5_INPUT_FILES)
@pytest.mark.parametrize("mutation", ["missing", "changed", "literal"])
def test_each_consumed_helper_and_its_literal_hash_is_mandatory(service_tree, name, mutation):
    relative = "requirements/service-builds/krb5/" + name
    path = service_tree / relative
    if mutation == "missing":
        path.unlink()
    elif mutation == "changed":
        path.write_bytes(path.read_bytes() + b"\n# unreviewed substitution\n")
        edit_manifest(service_tree, lambda data: data["files"].update(
            {relative: hashlib.sha256(path.read_bytes()).hexdigest()}))
    else:
        recipe = service_tree / "deploy/service-builds/Dockerfile.postgres"
        recipe.write_text(recipe.read_text().replace(PINS.KRB5_INPUT_FILES[name], "0" * 64))
        edit_manifest(service_tree, lambda data: data["files"].update(
            {"deploy/service-builds/Dockerfile.postgres": hashlib.sha256(recipe.read_bytes()).hexdigest()}))
    with pytest.raises(ValueError):
        PINS.check_service_builds(service_tree, PINS.inventory(service_tree))


@pytest.mark.parametrize("architecture,field,value", [
    ("x86_64", "sha256", "0" * 64), ("x86_64", "bytes", True), ("x86_64", "version", "1.22.4-r0"),
    ("x86_64", "architecture", "aarch64"), ("x86_64", "signature_members", [".SIGN.RSA.wrong.pub"]),
    ("aarch64", "architecture", "noarch"), ("aarch64", "component", "busybox"),
    ("aarch64", "source_kind", "alpine-publisher"),
])
def test_wrong_native_identity_or_signer_never_enters_inventory(service_tree, architecture, field, value):
    def change(manifest):
        record, = [item for item in manifest["packages"]["postgres"][architecture] if item["package"] == "krb5-libs"]
        record[field] = value
    edit_manifest(service_tree, change)
    with pytest.raises(ValueError):
        PINS.check_service_builds(service_tree, PINS.inventory(service_tree))


def postgres_graph():
    return SOURCE.expected_graph((ROOT / "deploy/service-builds/Dockerfile.postgres").read_bytes(),
                                 (ROOT / ".dockerignore").read_bytes(), "linux/amd64", "gosu")


def test_postgres_twenty_node_profile_connects_both_independent_native_helpers():
    graph = postgres_graph()
    assert len(graph) == 20 and graph[-1]["inputs"] == ["step18:0"]
    assert graph[15]["inputs"] == ["step1:0", "step4:0"]
    assert graph[16]["inputs"] == ["step15:0"] and graph[17]["inputs"] == ["step16:0"]
    assert graph[18]["inputs"] == ["step11:0", "step14:0", "step17:0", "step7:0"]
    assert graph[17]["op"]["Op"]["exec"]["network"] == 2
    mounts = graph[18]["op"]["Op"]["exec"]["mounts"]
    assert [(item["dest"], item["input"]) for item in mounts[1:]] == [
        ("/busybox", 1), ("/busybox-helper", 1), ("/krb5", 2), ("/krb5-helper", 2), ("/packages", 3)]
    assert all(item["readonly"] is True for item in mounts[1:])


@pytest.mark.parametrize("mutation", ["online", "missing-tmpfs", "disconnected", "wrong-copy", "writable",
                                      "fresh-context", "legacy-profile"])
def test_krb5_graph_substitution_and_online_builds_are_refused(mutation):
    expected = postgres_graph()
    actual = copy.deepcopy(expected)
    if mutation == "online":
        del actual[17]["op"]["Op"]["exec"]["network"]
    elif mutation == "missing-tmpfs":
        actual[17]["op"]["Op"]["exec"]["mounts"].pop()
    elif mutation == "disconnected":
        actual[18]["inputs"][2] = "step1:0"
    elif mutation == "wrong-copy":
        actual[15]["op"]["Op"]["file"]["actions"][0]["Action"]["copy"]["src"] = "/secrets/key"
    elif mutation == "writable":
        actual[18]["op"]["Op"]["exec"]["mounts"][3]["readonly"] = False
    elif mutation == "fresh-context":
        actual[18]["inputs"][2] = "step4:0"
    else:
        actual = actual[:17]
    assert SOURCE.reviewed_graph_equal(actual, expected, service="postgres") is False


def assert_publisher_check_not_selected(source):
    reason = "publisher-!check"
    delimiter = "# END_KRB5_WORKER_FUNCTIONS\n"
    assert source.count(delimiter) == 1, reason + ": worker boundary is not unique"
    shell = source.split(delimiter)[1].replace("\\\n", "")
    invocations = []
    logical = ""
    for line in shell.splitlines():
        if not logical:
            if not line.strip().startswith("run_owned_phase "):
                continue
            logical = line.strip()
        else:
            logical += "\n" + line
        try:
            arguments = shlex.split(logical, comments=True, posix=True)
        except ValueError:
            # Quoted awk/sh programs can contain unescaped physical newlines.
            # Source exhaustion below fails closed for an unfinished command.
            continue
        logical = ""
        if len(arguments) > 1 and arguments[1] == "abuild":
            invocations.append(arguments[2:])
        elif len(arguments) > 1 and arguments[1] == "env":
            index = 2
            while index < len(arguments) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", arguments[index]):
                index += 1
            if index < len(arguments) and arguments[index] == "abuild":
                invocations.append(arguments[index + 1:])
            else:
                assert "abuild" not in arguments[1:], reason + ": unrecognized abuild wrapper"
        else:
            assert "abuild" not in arguments[1:], reason + ": unrecognized abuild wrapper"
    assert not logical, reason + ": unfinished logical command"
    assert invocations, reason + ": no actual abuild command was recognized"
    assert all("check" not in arguments for arguments in invocations), reason + ": check was selected"


def test_corresponding_source_and_library_payload_exclude_private_and_server_material():
    paths = (HELPER / "package-paths.txt").read_text()
    assert not any(token in paths for token in ("usr/sbin", "usr/bin", "keytab", ".rsa", "/etc/"))
    source = (HELPER / "build.sh").read_text()
    assert "publisher_check_status=not_selected" in source
    assert_publisher_check_not_selected(source)
    for anchor in ('run_owned_phase abuild -F -d rootpkg',
                   'run_owned_phase env APK="apk --keys-dir $staged/keys" abuild -F -d index'):
        assert source.count(anchor) == 1
        with pytest.raises(AssertionError, match="publisher-!check"):
            assert_publisher_check_not_selected(source.replace(anchor, anchor + " check"))
    verified = source.index('sh "$helpers/install.sh" verify "$staged"')
    assert verified < source.rindex('\nhandoff_finalizer\n')
    assert 'test "$output" = /out || exit 2' in source
    assert 'syscall.Syscall6(' in source and 'CGO_ENABLED=0' in source
    assert 'KRB5_CONFIG=/dev/null' in source and 'KRB5CCNAME=FILE:/dev/null' in source
    names = (HELPER / "archive-paths.txt").read_text().splitlines()
    assert len(names) == len(set(names)) == 5
    assert all(name.startswith("aports-5802d23950b2684d1cd25f7103c37d7848f5d7a1/main/krb5/") for name in names)


@pytest.mark.skipif(sys.platform != "linux", reason="physical Linux symlink refusal")
@pytest.mark.parametrize("leaf", ["private", "public"])
def test_physical_dangling_signing_leaf_refused_before_any_openssl_or_export(tmp_path, leaf, physical_tools):
    keydir = tmp_path / "private-tmpfs-fixture"
    keydir.mkdir(mode=0o700)
    output = tmp_path / "unexported"
    (output / "keys").mkdir(parents=True)
    outside = tmp_path / "outside-must-not-be-created"
    sentinel = tmp_path / "unrelated-sentinel"
    sentinel.write_bytes(b"DO_NOT_TOUCH")
    name = "shadai-krb5-ephemeral.rsa" + (".pub" if leaf == "public" else "")
    (keydir / name).symlink_to(outside)
    executables = tmp_path / "stubs"
    executables.mkdir()
    invocation = tmp_path / "openssl-was-invoked"
    for command, body in {
        # Isolate leaf-path validation; the actual required tmpfs is separately
        # exercised by Docker. No private key operation runs in this test.
        "awk": "exit 0\n",
        "openssl": "printf invoked > " + shlex.quote(str(invocation)) + "\nexit 0\n",
    }.items():
        path = executables / command
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o700)
    text = (HELPER / "build.sh").read_text()
    function = text[text.index("prepare_signing_key() {"):text.index("prepare_aports_sources() {")]
    result = subprocess.run(["/bin/busybox", "ash", "-c", 'set -eu\n' + function + '\nprepare_signing_key "$1" "$2"',
                             "synthetic-signing-leaf-test", str(keydir), str(output)],
                            env={**os.environ, "PATH": str(executables) + ":" + os.defpath},
                            capture_output=True, timeout=5)
    assert result.returncode != 0
    assert not invocation.exists(), "OpenSSL ran before rejecting a dangling signing path"
    assert not outside.exists() and sentinel.read_bytes() == b"DO_NOT_TOUCH"
    assert list((output / "keys").iterdir()) == []


LIFECYCLE_TOOLS = sys.platform == "linux" and Path("/bin/busybox").is_file()
GO_BEGIN = b"// BEGIN_KRB5_RENAME_UTILITY"
GO_END = b"// END_KRB5_RENAME_UTILITY"


def embedded_go_source():
    source = (HELPER / "build.sh").read_bytes()
    assert source.splitlines().count(GO_BEGIN) == source.splitlines().count(GO_END) == 1
    return source[source.index(GO_BEGIN):source.index(GO_END) + len(GO_END)] + b"\n"


@pytest.fixture
def physical_tools():
    if not LIFECYCLE_TOOLS:
        pytest.skip("explicit pinned BusyBox/Linux physical proof required")
    receipt_name = os.environ.get("SHADAI_KRB5_TOOL_RECEIPT")
    binary_name = os.environ.get("SHADAI_KRB5_RENAME_UTILITY")
    barrier_name = os.environ.get("SHADAI_KRB5_BARRIER_UTILITY")
    if not all((receipt_name, binary_name, barrier_name)):
        pytest.skip("source-bound pinned Go/BusyBox tool receipt required")
    receipt = json.loads(Path(receipt_name).read_bytes())
    assert receipt["helper_sha256"] == hashlib.sha256((HELPER / "build.sh").read_bytes()).hexdigest()
    source = embedded_go_source()
    assert receipt["source_sha256"] == hashlib.sha256(source).hexdigest()
    _, supplied_source, derived = PROOF.source_bytes()
    assert supplied_source == source
    assert receipt["barrier_transform_sha256"] == PROOF.barrier_transform_digest()
    assert receipt["barrier_source_sha256"] == hashlib.sha256(derived).hexdigest()
    architecture = {"x86_64": (62, "x86_64", "amd64"), "aarch64": (183, "aarch64", "arm64")}
    machine, musl_arch, go_arch = architecture[platform.machine()]
    assert receipt["machine"] == machine
    assert receipt["go_ref"] == (
        "golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868")
    assert receipt["go_index_digest"] == receipt["go_ref"].split("@", 1)[1]
    digests = {receipt[name] for name in ("go_index_digest", "go_platform_manifest_digest", "go_config_digest")}
    assert len(digests) == 3
    assert all(len(value) == 71 and value.startswith("sha256:")
               and all(character in "0123456789abcdef" for character in value[7:]) for value in digests)
    assert receipt["go_version"].strip() == "go version go1.27.5 linux/" + go_arch
    for path, digest in ((Path(binary_name), receipt["binary_sha256"]),
                         (Path(barrier_name), receipt["barrier_binary_sha256"]),
                         (Path("/bin/busybox"), receipt["busybox_sha256"]),
                         (Path("/lib/ld-musl-" + musl_arch + ".so.1"), receipt["musl_sha256"])):
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest
        assert raw[:6] == b"\x7fELF\x02\x01" and int.from_bytes(raw[18:20], "little") == machine
    # CGO_ENABLED=0 must produce an executable without an ELF interpreter.
    raw = Path(binary_name).read_bytes()
    offset, size, count = (int.from_bytes(raw[a:b], "little") for a, b in ((32, 40), (54, 56), (56, 58)))
    assert count < 128 and all(int.from_bytes(raw[offset + i * size:offset + i * size + 4], "little") != 3
                              for i in range(count))
    result = subprocess.run(["/bin/busybox", "ash", "-c", "/bin/busybox --list"],
                            capture_output=True, timeout=3)
    assert result.returncode == 0
    assert {b"ash", b"sh", b"setsid", b"timeout", b"mv", b"stat"} <= set(result.stdout.splitlines())
    assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0
    return Path(binary_name), Path(barrier_name)


def controller_harness(tmp_path, tail, mutations=()):
    """Use the production controller verbatim, not a lifecycle reimplementation."""
    source = (HELPER / "build.sh").read_text()
    functions = source[source.index("record_cancel() {"):source.index('if test "$mode" = fetch; then')]
    # The private utility accepts owned fixture parent paths. The public helper
    # remains /out-only; this asserted relocation affects TEST cleanup only.
    original = '"$rename_utility" finalize "$work" / "$staged_device" "$staged_inode"'
    assert functions.count(original) == 1
    relocated = '"$rename_utility" finalize "$work" "$output_parent" "$staged_device" "$staged_inode"'
    functions = functions.replace(original, relocated)
    original_env = 'exec /bin/busybox env -i GOMAXPROCS=2 '
    assert functions.count(original_env) == 1
    fixture_env = (original_env + 'SHADAI_KRB5_BARRIER_STAGE="${SHADAI_KRB5_BARRIER_STAGE:-}" '
                   'SHADAI_KRB5_RENAME_BARRIER="${SHADAI_KRB5_RENAME_BARRIER:-}" '
                   'SHADAI_KRB5_TEST_IGNORE_LATER="${SHADAI_KRB5_TEST_IGNORE_LATER:-}" ')
    functions = functions.replace(original_env, fixture_env)
    start = source.index("phase_pid=\nphase_ready=no\nphase_number=0")
    setup = source[start:source.index('test -d "$work"', start)]
    script = tmp_path / "source-bound-controller.sh"
    combined = functions + '\nwork=$1; output=$2; output_parent=${output%/*}\n' + setup
    combined += '\nrename_utility=$SHADAI_KRB5_RENAME_UTILITY\n' + tail + '\nobserve_cancel\n'
    for old, new in mutations:
        assert combined.count(old) == 1
        combined = combined.replace(old, new)
    script.write_text("#!/bin/sh\nset -eu\n" + combined)
    (tmp_path / "controller-source.sha256").write_text(hashlib.sha256(source.encode()).hexdigest())
    return script


def process_identity(pid):
    try:
        with (Path("/proc") / str(pid) / "stat").open("rb") as stream:
            raw = stream.read(4096 + 1)
        assert len(raw) <= 4096, "unbounded fixture stat"
        value = raw.decode().rsplit(")", 1)[1].split()
        return value[0], value[19]
    except (FileNotFoundError, ProcessLookupError):
        return None


def session_identity(pid):
    observed = process_identity(pid)
    assert observed is not None
    return observed[1], os.getpgid(pid), os.getsid(pid)


LIFECYCLE_PAYLOAD = r'''import json, os, signal, subprocess, sys, time
from pathlib import Path
role, directory, behavior, end, gap = sys.argv[1:]
directory = Path(directory)
deadline = float(end)
assert role in ("worker", "child", "grandchild")
assert behavior in ("ignore-term", "stop-worker", "stop-leader")
assert gap in ("none", "stop", "handler")

def identity(role, pid):
    with Path("/proc/"+str(pid)+"/stat").open("rb") as stream:
        raw = stream.read(4096+1)
    assert len(raw) <= 4096
    fields = raw.decode().rsplit(")", 1)[1].split()
    assert len(fields) >= 20 and all(fields[index].isascii() and fields[index].isdigit()
                                    for index in (1, 2, 3, 19))
    return {"schema": 1, "role": role, "pid": pid, "starttime": fields[19],
            "pgid": int(fields[2]), "sid": int(fields[3])}

def publish(name, value, limit):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()+b"\n"
    assert len(raw) <= limit
    target = directory/name
    temporary = directory/(name+".tmp")
    fd = os.open(temporary, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        assert stream.write(raw) == len(raw)
    assert not target.exists() and not target.is_symlink()
    os.replace(temporary, target)

def pairs(values):
    result = {}
    for key, value in values:
        assert key not in result, "duplicate ACK field"
        result[key] = value
    return result

def ack(name):
    path = directory/(name+".ready.json")
    while not path.exists():
        assert not path.is_symlink() and time.monotonic() < deadline, "ACK readiness deadline"
        time.sleep(.005)
    with path.open("rb") as stream:
        raw = stream.read(1024+1)
    assert len(raw) <= 1024 and raw.endswith(b"\n")
    value = json.loads(raw, object_pairs_hook=pairs)
    assert set(value) == {"schema", "role", "pid", "starttime", "pgid", "sid"}
    assert type(value["schema"]) is int and value["schema"] == 1 and value["role"] == name
    return value

def gate(name):
    while not (directory/name).exists():
        assert time.monotonic() < deadline, "synthetic gate deadline"
        time.sleep(.005)

# Every positive role installs IGN before its own atomic ACK. The handler-gap
# counterexample DELIBERATELY sets DFL; inherited IGN is not claimed to be lost.
signal.signal(signal.SIGTERM, signal.SIG_DFL if role == "grandchild" and gap == "handler" else signal.SIG_IGN)
if role != "grandchild":
    child_role = "child" if role == "worker" else "grandchild"
    subprocess.Popen([sys.executable, __file__, child_role, str(directory), behavior, end, gap])
publish(role+".ready.json", identity(role, os.getpid()), 1024)
if role == "grandchild" and gap == "handler":
    gate("handler.release")
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
if role == "worker":
    child, grandchild = ack("child"), ack("grandchild")
    publish("owned.json", {"schema": 1, "processes": {
        "leader": identity("leader", os.getppid()), "worker": ack("worker"),
        "child": child, "grandchild": grandchild}}, 4096)
    if gap == "stop":
        gate("stop.release")
    if behavior == "stop-leader":
        os.kill(os.getppid(), signal.SIGSTOP)
    if behavior == "stop-worker":
        os.kill(os.getpid(), signal.SIGSTOP)
time.sleep(60)
'''


def lifecycle_snapshot(pid):
    path = Path("/proc") / str(pid) / "stat"
    try:
        with path.open("rb") as stream:
            raw = stream.read(4096 + 1)
    except FileNotFoundError as error:
        raise AssertionError("lifecycle identity died") from error
    assert len(raw) <= 4096 and b")" in raw, "malformed lifecycle stat"
    fields = raw.rsplit(b")", 1)[1].split()
    assert len(fields) >= 20 and len(fields[0]) == 1, "malformed lifecycle stat fields"
    assert all(re.fullmatch(rb"[0-9]+", fields[index]) for index in (1, 2, 3, 19)), "invalid stat number"
    return {"pid": pid, "state": fields[0].decode("ascii"), "ppid": int(fields[1]),
            "pgid": int(fields[2]), "sid": int(fields[3]), "starttime": fields[19].decode("ascii")}


def validate_lifecycle_ack(value, role):
    assert type(value) is dict and set(value) == {"schema", "role", "pid", "starttime", "pgid", "sid"}, \
        "malformed lifecycle ACK fields"
    assert type(value["schema"]) is int and value["schema"] == 1 and value["role"] == role, \
        "malformed lifecycle ACK role"
    assert all(type(value[name]) is int and value[name] > 0 for name in ("pid", "pgid", "sid")), \
        "malformed lifecycle ACK identity"
    assert type(value["starttime"]) is str and re.fullmatch(r"[0-9]+", value["starttime"]), \
        "malformed lifecycle ACK starttime"
    return value


def read_lifecycle_manifest(path, deadline):
    while not path.exists():
        assert not path.is_symlink(), "linked lifecycle manifest"
        assert time.monotonic() < deadline, "lifecycle manifest readiness deadline"
        time.sleep(0.005)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
        assert stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 4096
        raw = os.read(fd, 4097)
        assert len(raw) == info.st_size and raw.endswith(b"\n"), "malformed lifecycle manifest bytes"
    finally:
        os.close(fd)

    def pairs(values):
        result = {}
        for key, value in values:
            assert key not in result, "duplicate lifecycle manifest field"
            result[key] = value
        return result

    def nonfinite(_value):
        raise AssertionError("nonfinite lifecycle manifest value")

    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)
    assert type(value) is dict and set(value) == {"schema", "processes"}, "malformed lifecycle manifest fields"
    assert type(value["schema"]) is int and value["schema"] == 1, "malformed lifecycle manifest schema"
    roles = ("leader", "worker", "child", "grandchild")
    assert type(value["processes"]) is dict and set(value["processes"]) == set(roles), "malformed lifecycle roles"
    records = {role: validate_lifecycle_ack(value["processes"][role], role) for role in roles}
    assert len({record["pid"] for record in records.values()}) == 4, "duplicate lifecycle PID"
    return value


def matching_lifecycle_snapshot(record):
    observed = lifecycle_snapshot(record["pid"])
    assert all(observed[name] == record[name] for name in ("pid", "starttime", "pgid", "sid")), \
        "lifecycle identity changed"
    assert observed["state"] not in {"Z", "X", "x"}, "lifecycle participant died"
    return observed


def bind_lifecycle_payload(manifest, leader_ref, handles):
    records = manifest["processes"]
    assert (records["leader"]["pid"], records["leader"]["starttime"]) == leader_ref[:2], \
        "phase READY/manifest leader mismatch"
    for role in ("worker", "child", "grandchild"):
        record = records[role]
        matching_lifecycle_snapshot(record)
        handle = os.pidfd_open(record["pid"])
        handles.append((record["pid"], record["starttime"], handle))
        matching_lifecycle_snapshot(record)


def wait_lifecycle_preconditions(manifest, behavior, leader_ref, deadline):
    records = manifest["processes"]
    assert behavior in {"ignore-term", "stop-worker", "stop-leader"}
    assert (records["leader"]["pid"], records["leader"]["starttime"]) == leader_ref[:2]
    unmet = ["kernel readiness"]
    while time.monotonic() < deadline:
        live = {role: matching_lifecycle_snapshot(record) for role, record in records.items()}
        leader_pid = records["leader"]["pid"]
        unmet = []
        if any(value["pgid"] != leader_pid or value["sid"] != leader_pid for value in live.values()):
            unmet.append("phase PGID/SID")
        for child, parent in (("worker", "leader"), ("child", "worker"), ("grandchild", "child")):
            if live[child]["ppid"] != records[parent]["pid"]:
                unmet.append("PPID ancestry " + child)
        for role in ("worker", "child", "grandchild"):
            record = records[role]
            with (Path("/proc") / str(record["pid"]) / "status").open("rb") as stream:
                raw = stream.read(16384 + 1)
            assert len(raw) <= 16384, "unbounded lifecycle status"
            fields = [line for line in raw.splitlines() if line.startswith(b"SigIgn:")]
            assert len(fields) == 1, "missing or duplicate SigIgn"
            match = re.fullmatch(rb"SigIgn:\s+([0-9A-Fa-f]{1,32})", fields[0])
            assert match is not None, "malformed SigIgn"
            matching_lifecycle_snapshot(record)  # Bind status read to the same live identity.
            live[role]["SigIgn"] = match[1].decode("ascii")
            if not int(match[1], 16) & (1 << (15 - 1)):
                unmet.append("SIGTERM ignore " + role)
        stopped = {"stop-worker": "worker", "stop-leader": "leader"}.get(behavior)
        if stopped and live[stopped]["state"] not in {"T", "t"}:
            unmet.append("STOP " + stopped)
        if not unmet:
            assert time.monotonic() < deadline, "lifecycle precondition deadline: kernel checks completed too late"
            return {"schema": 1, "behavior": behavior, "processes": live}
        time.sleep(0.005)
    raise AssertionError("lifecycle precondition deadline: missing " + ", ".join(unmet))


@contextlib.contextmanager
def fixture_resources():
    resources = FixtureResources()
    primary = None
    try:
        yield resources
    except BaseException as error:
        primary = error
        raise
    finally:
        errors = resources.cleanup()
        if errors:
            if primary is None:
                raise BaseExceptionGroup("fixture cleanup failures", errors)
            primary.fixture_cleanup_errors = errors
            for error in errors:
                primary.add_note("Secondary fixture cleanup failure: " + repr(error))


class FixtureResources:
    def __init__(self):
        self.leader_ref = None
        self.handles = []
        self.process = None
        self.unrelated = None
        self.unrelated_identity = None

    def cleanup(self):
        errors = []

        def attempt(label, action):
            try:
                action()
            except BaseException as error:
                error.add_note("Fixture cleanup action: " + label)
                errors.append(error)

        references = ([self.leader_ref] if self.leader_ref is not None else []) + self.handles
        signal_errors = signal_fixture_references(self.leader_ref, self.handles)
        if signal_errors:
            errors.append(BaseExceptionGroup("fixture owned signaling failures", signal_errors))

        def finish_process(label, process):
            if process is None:
                return
            running = True
            try:
                running = process.poll() is None
            except BaseException as error:
                error.add_note("Fixture cleanup action: " + label + " poll")
                errors.append(error)
            if running:
                attempt(label + " terminate", process.terminate)
            attempt(label + " reap", lambda process=process: process.communicate(timeout=3))
            running = True
            try:
                running = process.poll() is None
            except BaseException as error:
                error.add_note("Fixture cleanup action: " + label + " final poll")
                errors.append(error)
            if running:
                attempt(label + " kill", process.kill)
                attempt(label + " final reap", lambda process=process: process.communicate(timeout=3))
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    attempt(label + " stream close", stream.close)

        # All identity-bound descriptors stay open until the ancestor is reaped.
        finish_process("controller", self.process)
        errors.extend(reap_fixture_references(references))
        for _pid, _started, handle in references:
            attempt("owned pidfd close", lambda handle=handle: os.close(handle))
        if self.unrelated is not None and self.unrelated_identity is not None:
            def confirm_unrelated():
                assert session_identity(self.unrelated.pid) == self.unrelated_identity
            attempt("unrelated identity", confirm_unrelated)
        finish_process("unrelated", self.unrelated)
        return errors


@contextlib.contextmanager
def lifecycle_fixture(tmp_path, behavior, cancel="term", gap="none"):
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    payload = work / "phase-worker.py"
    payload.write_text(LIFECYCLE_PAYLOAD)
    output = tmp_path / "must-not-export"
    script = controller_harness(tmp_path, '\nrun_owned_phase "$3" "$4" "$5" "$6" "$7" "$8" "$9"\n')
    # One shared absolute deadline, fixed at launch; process creation consumes
    # rather than extends the existing 1.8-second readiness allowance.
    deadline = time.monotonic() + 1.8
    command = ["/bin/busybox", "ash", str(script), str(work), str(output), sys.executable,
               str(payload), "worker", str(work), behavior, repr(deadline), gap]
    if cancel == "timeout":
        command = ["/bin/busybox", "timeout", "2", *command]
    with fixture_resources() as resources:
        resources.unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                                start_new_session=True)
        unrelated_identity = session_identity(resources.unrelated.pid)
        resources.unrelated_identity = unrelated_identity
        resources.process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                              start_new_session=True)
        leader_pid = int(wait_record(work / "phase-1.ready", timeout=max(0, deadline - time.monotonic())))
        before = lifecycle_snapshot(leader_pid)
        resources.leader_ref = retain_fixture_leader(leader_pid)
        after = lifecycle_snapshot(leader_pid)
        assert before["starttime"] == after["starttime"] == resources.leader_ref[1], "phase READY identity changed"
        assert after["state"] not in {"Z", "X", "x"}, "phase leader died before retention"
        manifest = read_lifecycle_manifest(work / "owned.json", deadline)
        bind_lifecycle_payload(manifest, resources.leader_ref, resources.handles)
        yield (resources.process, work, output, manifest, resources.leader_ref, deadline,
               resources.unrelated, unrelated_identity)


def assert_lifecycle_cancelled(process, output, manifest, unrelated, unrelated_identity):
    stdout, stderr = process.communicate(timeout=6)
    assert process.returncode != 0, (stdout, stderr)
    assert unrelated.poll() is None and session_identity(unrelated.pid) == unrelated_identity
    assert not output.exists()
    assert process_identity(manifest["processes"]["leader"]["pid"]) is None, "retained leader was not reaped"
    deadline = time.monotonic() + 3
    for record in manifest["processes"].values():
        while time.monotonic() < deadline:
            observed = process_identity(record["pid"])
            if observed is None or observed[1] != record["starttime"] or observed[0] == "Z":
                break
            time.sleep(0.005)
        observed = process_identity(record["pid"])
        assert observed is None or observed[1] != record["starttime"] or observed[0] == "Z", (record, observed)


@pytest.mark.skipif(not LIFECYCLE_TOOLS, reason="pinned BusyBox/Linux lifecycle proof required")
@pytest.mark.parametrize("architecture", ["amd64", "arm64"])
@pytest.mark.parametrize("phase", ["prebuild", "packing", "verifier"])
@pytest.mark.parametrize("cancel", ["term", "timeout"])
@pytest.mark.parametrize("behavior", ["ignore-term", "stop-worker", "stop-leader"])
def test_physical_real_flat_controller_cancels_owned_children_and_preserves_unrelated_session(
        tmp_path, architecture, phase, cancel, behavior, physical_tools, request):
    # These are synthetic expensive workloads at real call sites. They do not
    # execute or bypass archive/package validation and claim no native rebuild.
    source = (HELPER / "build.sh").read_text()
    call = {"prebuild": 'verify_locked_inputs "$platform"', "verifier": 'install.sh" verify "$staged"',
            "packing": 'pack_corresponding_source "$staged"' if architecture == "arm64" else
                       'cp "$work/publisher/krb5-libs.apk" "$staged/"'}[phase]
    assert call in source
    with lifecycle_fixture(tmp_path, behavior, cancel) as fixture:
        process, _work, output, manifest, leader_ref, deadline, unrelated, unrelated_identity = fixture
        observed = wait_lifecycle_preconditions(manifest, behavior, leader_ref, deadline)
        request.node.user_properties.append(("kernel_lifecycle_preconditions", json.dumps(observed, sort_keys=True)))
        if cancel == "term":
            process.send_signal(signal.SIGTERM)
        assert_lifecycle_cancelled(process, output, manifest, unrelated, unrelated_identity)


@pytest.mark.parametrize("gap", ["stop", "handler"])
def test_physical_lifecycle_readiness_rejects_early_legacy_records(tmp_path, physical_tools, gap, request):
    # STOP records really preceded STOP in the old fixture. The handler-gap
    # counterexample instead deliberately sets DFL; inherited IGN is not denied.
    behavior = "stop-worker" if gap == "stop" else "ignore-term"
    with lifecycle_fixture(tmp_path, behavior, gap=gap) as fixture:
        process, work, output, manifest, leader_ref, deadline, unrelated, unrelated_identity = fixture
        assert (work / "owned.json").is_file()
        for role in ("worker", "child", "grandchild"):
            assert (work / (role + ".ready.json")).is_file()
        short_deadline = min(deadline, time.monotonic() + 0.1)
        if gap == "stop":
            assert matching_lifecycle_snapshot(manifest["processes"]["worker"])["state"] not in {"T", "t"}
            missing = "missing STOP worker"
        else:
            pid = manifest["processes"]["grandchild"]["pid"]
            with (Path("/proc") / str(pid) / "status").open("rb") as stream:
                raw = stream.read(16384 + 1)
            assert len(raw) <= 16384, "unbounded lifecycle status"
            fields = raw.splitlines()
            ignored = [line.split()[1] for line in fields if line.startswith(b"SigIgn:")]
            assert len(ignored) == 1 and not int(ignored[0], 16) & (1 << (15 - 1))
            missing = "missing SIGTERM ignore grandchild"
        with pytest.raises(AssertionError, match=missing):
            wait_lifecycle_preconditions(manifest, behavior, leader_ref, short_deadline)
        (work / (gap + ".release")).touch()
        observed = wait_lifecycle_preconditions(manifest, behavior, leader_ref, deadline)
        request.node.user_properties.append(("kernel_lifecycle_preconditions", json.dumps(observed, sort_keys=True)))
        process.send_signal(signal.SIGTERM)
        assert_lifecycle_cancelled(process, output, manifest, unrelated, unrelated_identity)


@pytest.mark.parametrize("fault", ["second-lifecycle", "second-terminal", "reap-gap", "early-cleanup"])
def test_physical_fixture_cleanup_faults_preserve_ownership_and_primary_error(
        tmp_path, physical_tools, monkeypatch, fault, request):
    if fault.startswith("second-"):
        original_popen = subprocess.Popen
        acquired = []

        def fail_second(*args, **kwargs):
            if acquired:
                raise OSError("synthetic second Popen failure")
            process = original_popen(*args, **kwargs)
            acquired.append(process)
            return process

        monkeypatch.setattr(subprocess, "Popen", fail_second)
        context = (lifecycle_fixture(tmp_path, "ignore-term") if fault == "second-lifecycle" else
                   terminal_fixture(tmp_path, physical_tools, "after-notify"))
        with pytest.raises(OSError, match="synthetic second Popen failure"):
            with context:
                pytest.fail("failed process acquisition reached fixture body")
        assert len(acquired) == 1 and acquired[0].poll() is not None
        assert process_identity(acquired[0].pid) is None
        return

    if fault == "reap-gap":
        with fixture_resources() as resources:
            resources.process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                                  start_new_session=True)
            resources.unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                                    start_new_session=True)
            unrelated_identity = session_identity(resources.unrelated.pid)
            resources.unrelated_identity = unrelated_identity
            resources.leader_ref = retain_fixture_leader(resources.process.pid)
            original_getpgid = os.getpgid
            entered = []

            def reap_before_getpgid(pid):
                if pid == resources.process.pid:
                    resources.process.kill()
                    resources.process.wait(timeout=3)
                    entered.append(pid)
                    raise ProcessLookupError("synthetic identity/getpgid disappearance")
                return original_getpgid(pid)

            def forbidden_group_signal(*_args):
                pytest.fail("numeric group signal followed reaping")

            with monkeypatch.context() as patch:
                patch.setattr(os, "getpgid", reap_before_getpgid)
                patch.setattr(os, "killpg", forbidden_group_signal)
                handle = resources.leader_ref[2]
                release_fixture_leader(resources.leader_ref)
                resources.leader_ref = None
            assert entered == [resources.process.pid]
            with pytest.raises(OSError):
                os.fstat(handle)
            assert resources.unrelated.poll() is None
            assert session_identity(resources.unrelated.pid) == unrelated_identity
        return

    opened_handles = {}
    original_pidfd_open = os.pidfd_open

    def track_pidfd(pid, *args):
        identity = process_identity(pid)
        assert identity is not None
        handle = original_pidfd_open(pid, *args)
        opened_handles[handle] = (pid, identity[1])
        return handle

    group_attempts, unrelated_attempts = [], []

    def fail_group_signal(*args):
        group_attempts.append(args)
        raise PermissionError("synthetic earlier group cleanup denial")

    monkeypatch.setattr(os, "pidfd_open", track_pidfd)
    with pytest.raises(RuntimeError, match="primary fixture failure") as caught:
        with lifecycle_fixture(tmp_path, "ignore-term") as fixture:
            process, _work, _output, manifest, leader_ref, deadline, unrelated, unrelated_identity = fixture
            wait_lifecycle_preconditions(manifest, "ignore-term", leader_ref, deadline)
            original_terminate = unrelated.terminate
            worker = manifest["processes"]["worker"]
            worker_fds = [fd for fd, value in opened_handles.items() if value == (worker["pid"], worker["starttime"])]
            assert len(worker_fds) == 1
            worker_fd = worker_fds[0]
            original_waitid, original_close = os.waitid, os.close
            injected, actual_reaps, closed, violations, close_records = [], [], [], [], []
            active_handles = set(opened_handles)

            def transient_waitid(idtype, handle, options):
                if idtype == os.P_PIDFD and handle == worker_fd:
                    if not injected:
                        current = process_identity(worker["pid"])
                        assert current is not None and current[1] == worker["starttime"]
                        injected.append({"pid": worker["pid"], "state": current[0], "starttime": current[1]})
                        raise ChildProcessError(errno.ECHILD, "synthetic transient adoption ECHILD")
                    result = original_waitid(idtype, handle, options)
                    if result is not None:
                        actual_reaps.append({"si_pid": result.si_pid, "si_code": result.si_code,
                                             "si_status": result.si_status})
                    return result
                return original_waitid(idtype, handle, options)

            def track_close(handle):
                if handle not in active_handles:
                    return original_close(handle)
                pid, started = opened_handles[handle]
                current = process_identity(pid)
                record = {"pid": pid, "starttime": started, "controller_returncode": process.returncode,
                          "matching_identity": current is not None and current[1] == started}
                close_records.append(record)
                if process.returncode is None or record["matching_identity"]:
                    violations.append(record)
                result = original_close(handle)
                active_handles.remove(handle)
                closed.append(handle)
                return result

            def terminate_unrelated():
                assert unrelated.poll() is None and session_identity(unrelated.pid) == unrelated_identity
                unrelated_attempts.append(unrelated.pid)
                original_terminate()

            monkeypatch.setattr(unrelated, "terminate", terminate_unrelated)
            monkeypatch.setattr(os, "killpg", fail_group_signal)
            monkeypatch.setattr(os, "waitid", transient_waitid)
            monkeypatch.setattr(os, "close", track_close)
            raise RuntimeError("primary fixture failure")
    assert group_attempts and unrelated_attempts == [unrelated.pid]
    assert process.poll() is not None and unrelated.poll() is not None
    assert len(opened_handles) == 4
    assert len(injected) == 1
    assert actual_reaps and all(result["si_pid"] == worker["pid"] for result in actual_reaps)
    assert not violations and set(closed) == set(opened_handles) and not active_handles
    for handle in opened_handles:
        with pytest.raises(OSError):
            os.fstat(handle)
    errors = caught.value.fixture_cleanup_errors
    assert len(errors) == 1 and isinstance(errors[0], BaseExceptionGroup)
    assert any(isinstance(error, PermissionError) for error in errors[0].exceptions)
    assert all(process_identity(record["pid"]) is None for record in manifest["processes"].values())
    request.node.user_properties.append(("fixture_reap_outcomes", json.dumps({
        "synthetic_transient_echild": injected, "real_worker_reap": actual_reaps,
        "close_order": close_records, "violations": violations}, sort_keys=True)))


@pytest.mark.skipif(not LIFECYCLE_TOOLS, reason="pinned BusyBox/Linux lifecycle proof required")
@pytest.mark.parametrize("status", [0, 7])
def test_physical_real_controller_preserves_phase_status_and_kills_successful_leftover(
        tmp_path, status, physical_tools):
    work = tmp_path / "work"
    work.mkdir()
    child_record = tmp_path / "leftover.pid"
    script = controller_harness(tmp_path, '\nrun_owned_phase sh -c \'sleep 60 & echo $! > "$1"; exit "$2"\' '
                               'synthetic-phase "$3" "$4"\n')
    result = subprocess.run(["/bin/busybox", "ash", str(script), str(work), str(tmp_path / "absent"),
                             str(child_record), str(status)],
                            capture_output=True, timeout=5)
    assert result.returncode == status, result.stderr
    observed = process_identity(int(child_record.read_text()))
    assert observed is None or observed[0] == "Z"


@pytest.mark.parametrize("stage", ["after-publish", "before-decision"])
@pytest.mark.parametrize("notification", CANCEL_SIGNALS)
def test_physical_cancel_after_atomic_publish_revokes_only_owned_inode(
        tmp_path, physical_tools, stage, notification):
    with terminal_fixture(tmp_path, physical_tools, stage) as terminal:
        terminal.ready(stage)
        assert terminal.output.stat().st_ino == terminal.identity.st_ino
        terminal.process.send_signal(notification)
        terminal.recorded(stage, 1)
        terminal.release(stage)
        terminal.finish(128 + notification)
        assert not terminal.output.exists()
        assert (terminal.work / "rejected-output").stat().st_ino == terminal.identity.st_ino


@pytest.mark.skipif(not LIFECYCLE_TOOLS, reason="pinned BusyBox/Linux cross-device proof required")
def test_physical_real_publication_refuses_cross_device_before_any_copy(tmp_path, physical_tools):
    import tempfile

    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    staged = work / "completed-output"
    staged.mkdir(mode=0o700)
    (staged / "public-manifest").write_text("synthetic public data")
    foreign_parent = Path(tempfile.mkdtemp(prefix="krb5-cross-device-", dir="/dev/shm"))
    output = foreign_parent / "out"
    sentinel = foreign_parent / "unrelated"
    sentinel.write_text("DO_NOT_TOUCH")
    try:
        assert staged.stat().st_dev != foreign_parent.stat().st_dev, "physical proof requires distinct filesystems"
        identity = staged.stat()
        result = subprocess.run([str(physical_tools[0]), "finalize", str(work), str(foreign_parent),
                                 str(identity.st_dev), str(identity.st_ino)], capture_output=True, timeout=5)
        assert result.returncode != 0 and not output.exists()
        assert (staged / "public-manifest").read_text() == "synthetic public data"
        assert sentinel.read_text() == "DO_NOT_TOUCH"
    finally:
        sentinel.unlink()
        foreign_parent.rmdir()


def wait_record(path, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            with path.open("rb") as stream:
                raw = stream.read(1024 + 1)
            assert len(raw) <= 1024
            if raw.endswith(b"\n"):
                return raw.decode().strip()
        time.sleep(0.01)
    pytest.fail("synthetic scheduling barrier did not become ready")


def retain_fixture_leader(pid):
    observed = process_identity(pid)
    assert observed is not None
    return pid, observed[1], os.pidfd_open(pid)


def signal_fixture_references(leader_ref, payload_refs):
    """Signal registered identities without waiting or closing reservations."""
    errors = []
    def attempt(label, action):
        try:
            action()
        except BaseException as error:
            error.add_note("Fixture signaling action: " + label)
            errors.append(error)
    if leader_ref is not None:
        pid, started, _handle = leader_ref
        def signal_group():
            observed = process_identity(pid)
            if observed is None or observed[1] != started:
                return
            try:
                group = os.getpgid(pid)
            except ProcessLookupError:
                return
            observed = process_identity(pid)
            if observed is None or observed[1] != started or group != pid:
                return
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        attempt("leader group", signal_group)
    references = ([leader_ref] if leader_ref is not None else []) + payload_refs
    for pid, _started, handle in references:
        def signal_exact(handle=handle):
            try:
                signal.pidfd_send_signal(handle, signal.SIGKILL)
            except ProcessLookupError:
                pass
        attempt("owned pidfd " + str(pid), signal_exact)
    return errors


def reap_fixture_references(references):
    """One shared post-ancestor bound; ECHILD alone never proves completion."""
    pending = list(references)
    errors = []
    deadline = time.monotonic() + 3
    terminal_codes = {os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED}
    roles = {reference[2]: role for role, reference in
             zip(("leader", "worker", "child", "grandchild"), references, strict=False)}
    def original_visible(reference):
        pid, started, _handle = reference
        observed = process_identity(pid)
        return observed is not None and observed[1] == started
    while pending and time.monotonic() < deadline:
        for reference in list(pending):
            if time.monotonic() >= deadline:
                break
            pid, _started, handle = reference
            try:
                if not original_visible(reference):
                    pending.remove(reference)
                    continue
                try:
                    result = os.waitid(os.P_PIDFD, handle, os.WEXITED | os.WNOHANG)
                except OSError as error:
                    if error.errno in {errno.ECHILD, errno.ESRCH}:
                        if not original_visible(reference):
                            pending.remove(reference)
                        elif error.errno == errno.ESRCH:
                            raise AssertionError("ESRCH for a still-visible original fixture identity") from error
                        continue  # Matching live/Z identity after ECHILD stays pending.
                    raise
                if result is not None:
                    assert result.si_pid == pid and result.si_code in terminal_codes, "unexpected owned waitid result"
                    if not original_visible(reference):
                        pending.remove(reference)
            except BaseException as error:
                error.add_note("Exact fixture reap " + roles[handle] + " PID " + str(pid))
                errors.append(error)
                pending.remove(reference)  # Failed, not successfully reaped; attempt the remaining identities.
        if pending and time.monotonic() < deadline:
            time.sleep(0.005)
    for reference in pending:
        try:
            if original_visible(reference):
                observed = lifecycle_snapshot(reference[0])
                observed["role"] = roles[reference[2]]
                errors.append(AssertionError("Exact fixture reap deadline: " + json.dumps(observed, sort_keys=True)))
        except BaseException as error:
            errors.append(error)
    return errors


def release_fixture_leader(identity):
    """One-shot adapter for the already-reaped getpgid counterexample."""
    errors = signal_fixture_references(identity, [])
    errors.extend(reap_fixture_references([identity]))
    try:
        os.close(identity[2])
    except BaseException as error:
        errors.append(error)
    if errors:
        raise BaseExceptionGroup("retained fixture leader cleanup failures", errors)


@pytest.mark.parametrize("old_exit_trap", [True, False], ids=["old-red", "new-green"])
def test_physical_recorded_cancel_registers_launch_before_observation(tmp_path, physical_tools, old_exit_trap):
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    gap = '  phase_pid=$!\n  observe_cancel\n'
    barrier = ('  printf "%s\\n" "$!" > "$work/launch.fixture"\n'
               '  while test ! -f "$work/launch.release"; do /bin/busybox sleep 0.02; done\n')
    mutations = [(gap, barrier + gap)]
    if old_exit_trap:
        mutations.append(("trap 'record_cancel 143' TERM", "trap 'exit 143' TERM"))
    script = controller_harness(tmp_path, '\nrun_owned_phase /bin/busybox touch "$work/payload"\n', mutations)
    with fixture_resources() as resources:
        resources.unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                                start_new_session=True)
        resources.unrelated_identity = session_identity(resources.unrelated.pid)
        unrelated = resources.unrelated
        unrelated_identity = session_identity(unrelated.pid)
        resources.process = subprocess.Popen(["/bin/busybox", "ash", str(script), str(work), str(tmp_path / "out")],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        process = resources.process
        leader = None
        resources.leader_ref = retain_fixture_leader(int(wait_record(work / "launch.fixture")))
        leader = resources.leader_ref
        process.send_signal(signal.SIGTERM)
        (work / "launch.release").touch()
        # The deliberately leaking old mutant also retains inherited pipe FDs.
        # Reap its controller before observing/killing that exact orphan leader.
        assert process.wait(timeout=5) == 143
        observed = process_identity(leader[0])
        if old_exit_trap:
            # The exact exit-trap mutant reproduces the former launch-gap leak.
            assert observed is not None and observed[0] != "Z" and observed[1] == leader[1]
        else:
            assert observed is None or observed[1] != leader[1], "retained leader was not reaped"
        assert not (work / "phase-1.go").exists() and not (work / "payload").exists()
        assert unrelated.poll() is None and session_identity(unrelated.pid) == unrelated_identity
        assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("record,status", [("ready", 0), ("status", 0), ("status", 7)])
@pytest.mark.parametrize("old_visible_record", [True, False], ids=["old-red", "new-green"])
def test_physical_atomic_phase_record_waits_for_complete_record(
        tmp_path, physical_tools, record, status, old_visible_record):
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    value = '"$$"' if record == "ready" else '"$status"'
    original = f'(umask 077; set -C; printf "%s\\n" {value} > "$marker.{record}.tmp")'
    destination = record if old_visible_record else record + ".tmp"
    replacement = ('(umask 077; set -C; { printf "%s\\n" "$$" > "$marker.fixture-created"; '
                   'while test ! -f "$marker.fixture-release"; do /bin/busybox sleep 0.02; done; '
                   f'printf "%s\\n" {value}; }} > "$marker.{destination}")')
    mutations = [(original, replacement)]
    script = controller_harness(tmp_path, f'\nrun_owned_phase /bin/busybox ash -c "exit {status}"\n', mutations)
    with fixture_resources() as resources:
        resources.process = subprocess.Popen(["/bin/busybox", "ash", str(script), str(work), str(tmp_path / "out")],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        process = resources.process
        resources.leader_ref = retain_fixture_leader(int(wait_record(work / "phase-1.fixture-created")))
        if old_visible_record:
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 125, (stdout, stderr)
        else:
            time.sleep(0.05)
            assert process.poll() is None
            assert (work / f"phase-1.{record}.tmp").read_bytes() == b""
            assert not (work / f"phase-1.{record}").exists()
            if record == "ready":
                assert not (work / "phase-1.go").exists()
            (work / "phase-1.fixture-release").touch()
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == status, (stdout, stderr)
        assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("boundary", ["before-ready", "before-go", "teardown"])
def test_physical_recorded_cancel_at_handshake_and_teardown(tmp_path, physical_tools, boundary):
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    barrier = ('  printf "%s\\n" "$phase_pid" > "$work/boundary.fixture"\n'
               '  while test ! -f "$work/boundary.release"; do /bin/busybox sleep 0.02; done\n')
    if boundary == "before-ready":
        needle = '  phase_pid=$!\n  observe_cancel\n'
        replacement = '  phase_pid=$!\n' + barrier + '  observe_cancel\n'
    elif boundary == "before-go":
        needle = '  phase_ready=yes\n  observe_cancel\n'
        replacement = '  phase_ready=yes\n' + barrier + '  observe_cancel\n'
    else:
        needle = '  if test -n "$phase_pid"; then\n'
        replacement = needle + barrier
    script = controller_harness(tmp_path, '\nrun_owned_phase /bin/busybox touch "$work/payload"\n',
                                [(needle, replacement)])
    with fixture_resources() as resources:
        resources.unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                                start_new_session=True)
        resources.unrelated_identity = session_identity(resources.unrelated.pid)
        unrelated = resources.unrelated
        resources.process = subprocess.Popen(["/bin/busybox", "ash", str(script), str(work), str(tmp_path / "out")],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        process = resources.process
        leader = None
        resources.leader_ref = retain_fixture_leader(int(wait_record(work / "boundary.fixture")))
        leader = resources.leader_ref
        process.send_signal(signal.SIGTERM)
        (work / "boundary.release").touch()
        stdout, stderr = process.communicate(timeout=5)
        assert process.returncode == 143, (stdout, stderr)
        observed = process_identity(leader[0])
        assert observed is None or observed[1] != leader[1], "retained leader was not reaped"
        assert unrelated.poll() is None
        if boundary != "teardown":
            assert not (work / "payload").exists() and not (work / "phase-1.go").exists()


def test_physical_interrupted_wait_retries_without_resignaling_reaped_leader(tmp_path, physical_tools):
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    # Actual TERM records a new generation during the first wait. The asserted
    # wrapper returns its interrupted status without reaping; the second invokes
    # the real ash builtin. Group signals are real, counted before either wait.
    wrappers = '''
wait_count=0
group_signal_count=0
kill() {
  case "$1" in -TERM|-KILL) group_signal_count=$((group_signal_count + 1)) ;; esac
  command kill "$@"
}
wait() {
  wait_count=$((wait_count + 1))
  if test "$wait_count" -eq 1; then
    kill -TERM $$
    return 143
  fi
  command wait "$@"
}
run_owned_phase /bin/busybox true
'''
    # The successful phase observes cancellation before it returns; record the
    # controller's counters immediately after its completed wait loop.
    needle = '    phase_pid=\n    phase_ready=no\n'
    replacement = ('    printf "%s %s\\n" "$wait_count" "$group_signal_count" > "$work/wait.fixture"\n' + needle)
    script = controller_harness(tmp_path, wrappers, [(needle, replacement)])
    result = subprocess.run(["/bin/busybox", "ash", str(script), str(work), str(tmp_path / "out")],
                            capture_output=True, timeout=5)
    assert result.returncode == 143, result.stderr
    # Two group signals plus the injected direct TERM; no group signal on retry.
    assert (work / "wait.fixture").read_text().strip() == "2 3"


def rename_fixture(tmp_path):
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    staged = work / "completed-output"
    staged.mkdir(mode=0o700)
    (staged / "public-manifest").write_bytes(b"public fixture")
    identity = staged.stat()
    return work, staged, identity


class TerminalRun:
    def __init__(self, process, work, identity, prefix, output, unrelated):
        self.process, self.work, self.identity = process, work, identity
        self.prefix, self.output = prefix, output
        self.unrelated = unrelated
        self.unrelated_identity = session_identity(unrelated.pid)

    def path(self, stage, suffix):
        return Path(str(self.prefix) + "." + stage + "." + suffix)

    def ready(self, stage):
        assert int(wait_record(self.path(stage, "ready"))) == self.process.pid
        assert self.process.poll() is None
        assert self.unrelated.poll() is None
        assert session_identity(self.unrelated.pid) == self.unrelated_identity
        # Threads are allowed; the terminal transaction must create no process.
        tasks = list((Path("/proc") / str(self.process.pid) / "task").iterdir())
        assert len(tasks) < 128
        for task in tasks:
            try:
                assert (task / "children").read_bytes().strip() == b""
            except FileNotFoundError:  # A Go runtime thread can retire meanwhile.
                pass
        for record in self.work.glob("phase-*.ready"):
            assert process_identity(int(record.read_text())) is None, "normal phase leader was not reaped"

    def recorded(self, stage, count):
        deadline = time.monotonic() + 3
        path = self.path(stage, "notifications")
        while time.monotonic() < deadline:
            if path.is_file():
                raw = path.read_bytes()
                if raw.endswith(b"\n") and raw.strip().isdigit() and int(raw) >= count:
                    return
            assert self.process.poll() is None
            time.sleep(0.005)
        pytest.fail("signal was not recorded by the real notification channel")

    def release(self, stage):
        self.path(stage, "go").touch()

    def finish(self, status):
        stdout, stderr = self.process.communicate(timeout=5)
        assert self.process.returncode == status, (stdout, stderr)
        assert self.unrelated.poll() is None
        assert session_identity(self.unrelated.pid) == self.unrelated_identity
        return stdout, stderr


@contextlib.contextmanager
def terminal_fixture(tmp_path, tools, stages, *, shell=False, mutations=(),
                     stderr=subprocess.PIPE, preexec_fn=None, extra_env=None, phase_status=0):
    work, _, identity = rename_fixture(tmp_path)
    prefix, output = tmp_path / "terminal-barrier", tmp_path / "out"
    environment = {**os.environ, "GOMAXPROCS": "2", "SHADAI_KRB5_BARRIER_STAGE": stages,
                   "SHADAI_KRB5_RENAME_BARRIER": str(prefix), **(extra_env or {})}
    if shell:
        tail = (f'\nrun_owned_phase /bin/busybox ash -c "exit {phase_status}"\n'
                'rename_utility=$SHADAI_KRB5_BARRIER_UTILITY\n'
                f'staged_device={identity.st_dev}\nstaged_inode={identity.st_ino}\n'
                'handoff_finalizer\n')
        script = controller_harness(tmp_path, tail, mutations)
        command = ["/bin/busybox", "ash", str(script), str(work), str(output)]
    else:
        command = [str(tools[1]), "finalize", str(work), str(tmp_path),
                   str(identity.st_dev), str(identity.st_ino)]
    with fixture_resources() as resources:
        resources.unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                                start_new_session=True)
        resources.unrelated_identity = session_identity(resources.unrelated.pid)
        resources.process = subprocess.Popen(command, env=environment, stdout=subprocess.PIPE, stderr=stderr,
                                              start_new_session=True, preexec_fn=preexec_fn)
        yield TerminalRun(resources.process, work, identity, prefix, output, resources.unrelated)


def run_rename(binary, operation, work, parent, identity, **kwargs):
    return subprocess.run([str(binary), operation, str(work), str(parent),
                           str(identity.st_dev), str(identity.st_ino)], capture_output=True, timeout=5, **kwargs)


def test_physical_private_finalize_commits_output(tmp_path, physical_tools):
    work, staged, identity = rename_fixture(tmp_path)
    binary = physical_tools[0]
    assert run_rename(binary, "finalize", work, tmp_path, identity).returncode == 0
    assert not staged.exists() and (tmp_path / "out").stat().st_ino == identity.st_ino
    assert not (work / "rejected-output").exists()


@pytest.mark.parametrize("kind", ["file", "directory", "dangling", "symlink"])
def test_physical_private_rename_never_replaces_preexisting_output(tmp_path, physical_tools, kind):
    work, staged, identity = rename_fixture(tmp_path)
    output = tmp_path / "out"
    sentinel = tmp_path / "sentinel"
    sentinel.write_bytes(b"DO_NOT_TOUCH")
    if kind == "file":
        output.write_bytes(b"DO_NOT_TOUCH")
    elif kind == "directory":
        output.mkdir()
        (output / "unrelated").write_bytes(b"DO_NOT_TOUCH")
    else:
        output.symlink_to(sentinel if kind == "symlink" else tmp_path / "missing")
    before = output.lstat()
    result = run_rename(physical_tools[0], "finalize", work, tmp_path, identity)
    assert result.returncode == 125 and b"cleanup refused" in result.stderr
    assert output.lstat().st_ino == before.st_ino and staged.stat().st_ino == identity.st_ino
    assert sentinel.read_bytes() == b"DO_NOT_TOUCH"


@pytest.mark.parametrize("parent", ["work", "output"])
@pytest.mark.parametrize("ancestor", [False, True])
def test_physical_private_rename_refuses_symlink_parent_components(tmp_path, physical_tools, parent, ancestor):
    work, staged, identity = rename_fixture(tmp_path)
    link = tmp_path / "alias"
    link.symlink_to(tmp_path if ancestor else (work if parent == "work" else tmp_path), target_is_directory=True)
    if parent == "output" and ancestor:
        (tmp_path / "nested").mkdir(mode=0o700)
    actual_work = (link / "work" if ancestor else link) if parent == "work" else work
    actual_output = (link / "nested" if ancestor else link) if parent == "output" else tmp_path
    result = run_rename(physical_tools[0], "finalize", actual_work, actual_output, identity)
    assert result.returncode == 125 and staged.exists() and not (tmp_path / "out").exists()
    assert not (tmp_path / "nested/out").exists()


@pytest.mark.parametrize("alias", ["work", "staging", "quarantine", "public-is-work"])
def test_physical_private_rename_refuses_overlapping_namespaces(tmp_path, physical_tools, alias):
    work, staged, identity = rename_fixture(tmp_path)
    if alias == "public-is-work":
        work.rename(tmp_path / "out")
        work = tmp_path / "out"
        parent = tmp_path
    else:
        parent = {"work": work, "staging": staged, "quarantine": work / "rejected-output"}[alias]
        if alias == "quarantine":
            parent.mkdir(mode=0o700)
    result = run_rename(physical_tools[0], "finalize", work, parent, identity)
    assert result.returncode == 125 and (work / "completed-output/public-manifest").read_bytes() == b"public fixture"


@pytest.mark.parametrize("changed", ["work-mode", "parent-mode", "wrong-owner", "wrong-device", "wrong-inode"])
def test_physical_private_rename_refuses_unsafe_metadata(tmp_path, physical_tools, changed):
    work, staged, identity = rename_fixture(tmp_path)
    parent = tmp_path
    args = [str(physical_tools[0]), "finalize", str(work), str(parent), str(identity.st_dev), str(identity.st_ino)]
    if changed == "work-mode":
        work.chmod(0o755)
    elif changed == "parent-mode":
        tmp_path.chmod(0o777)
    elif changed == "wrong-owner":
        if os.geteuid() == 0:
            os.chown(tmp_path, 1, 1)
        else:
            args[3] = "/"
    elif changed == "wrong-device":
        args[4] = str(identity.st_dev + 1)
    else:
        args[5] = str(identity.st_ino + 1)
    try:
        result = subprocess.run(args, capture_output=True, timeout=5)
        assert result.returncode == 125 and staged.exists() and not (tmp_path / "out").exists()
    finally:
        if changed == "parent-mode":
            tmp_path.chmod(0o700)
        if changed == "wrong-owner" and os.geteuid() == 0:
            os.chown(tmp_path, 0, 0)


@pytest.mark.parametrize("unrelated", ["different-output", "occupied-quarantine", "missing-output", "symlink-output"])
def test_physical_private_rename_cleanup_preserves_unrelated_entry(tmp_path, physical_tools, unrelated):
    with terminal_fixture(tmp_path, physical_tools, "after-publish") as terminal:
        terminal.ready("after-publish")
        sentinel = tmp_path / "unrelated"
        sentinel.write_bytes(b"DO_NOT_TOUCH")
        if unrelated in ("different-output", "missing-output", "symlink-output"):
            terminal.output.rename(terminal.work / "moved-by-fixture")
            if unrelated == "different-output":
                terminal.output.mkdir()
                (terminal.output / "unrelated").write_bytes(b"DO_NOT_TOUCH")
            elif unrelated == "symlink-output":
                terminal.output.symlink_to(sentinel)
        else:
            quarantine = terminal.work / "rejected-output"
            quarantine.mkdir()
            (quarantine / "unrelated").write_bytes(b"DO_NOT_TOUCH")
        before = terminal.output.lstat() if unrelated != "missing-output" else None
        terminal.process.send_signal(signal.SIGTERM)
        terminal.recorded("after-publish", 1)
        terminal.release("after-publish")
        _, stderr = terminal.finish(143)
        assert sentinel.read_bytes() == b"DO_NOT_TOUCH"
        if before is not None:
            assert terminal.output.lstat().st_ino == before.st_ino
            assert stderr == b"Owned krb5 publication cleanup refused\n"
        else:
            assert not terminal.output.exists() and stderr == b""


def test_physical_private_rename_target_created_at_syscall_is_not_replaced(tmp_path, physical_tools):
    with terminal_fixture(tmp_path, physical_tools, "before-rename") as terminal:
        terminal.ready("before-rename")
        (tmp_path / "out").write_bytes(b"DO_NOT_TOUCH")
        terminal.release("before-rename")
        terminal.finish(125)
        assert (terminal.work / "completed-output").stat().st_ino == terminal.identity.st_ino
        assert (tmp_path / "out").read_bytes() == b"DO_NOT_TOUCH"


def deny_rename_syscall():
    # Per-child seccomp injection: same actual production binary, no source hook.
    class Instruction(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]

    class Program(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.POINTER(Instruction))]

    number = {"x86_64": 316, "aarch64": 276}[platform.machine()]
    instructions = (Instruction * 4)(Instruction(0x20, 0, 0, 0), Instruction(0x15, 0, 1, number),
                                      Instruction(0x06, 0, 0, 0x00050000 | 38),
                                      Instruction(0x06, 0, 0, 0x7FFF0000))
    program = Program(4, instructions)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.prctl(22, 2, ctypes.byref(program), 0, 0) != 0:
        os._exit(124)


def test_physical_private_rename_unavailable_syscall_has_no_fallback(tmp_path, physical_tools):
    work, staged, identity = rename_fixture(tmp_path)
    binary = physical_tools[0]
    result = run_rename(binary, "finalize", work, tmp_path, identity, preexec_fn=deny_rename_syscall)
    assert result.returncode == 125, result.stderr
    assert staged.stat().st_ino == identity.st_ino and not (tmp_path / "out").exists()
    assert run_rename(binary, "finalize", work, tmp_path, identity).returncode == 0


@pytest.mark.parametrize("mode", ["fetch", "build"])
@pytest.mark.parametrize("output", ["/", "/out/", "/out/../out", "/work/shadai-krb5", "relative", "/tmp/out"])
def test_physical_literal_output_rejected_before_work_or_command(tmp_path, physical_tools, mode, output):
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    marker = tmp_path / "command-invoked"
    for name in ("apk", "mkdir", "wget", "openssl"):
        script = stubs / name
        script.write_text("#!/bin/sh\nprintf invoked > " + shlex.quote(str(marker)) + "\nexit 99\n")
        script.chmod(0o700)
    result = subprocess.run(["/bin/busybox", "ash", str(HELPER / "build.sh"), mode, output],
                            env={**os.environ, "PATH": str(stubs) + ":" + os.defpath}, capture_output=True, timeout=5)
    assert result.returncode == 2 and not marker.exists()


@pytest.mark.parametrize("field,value", [(0, "unknown"), (0, "publish"), (0, "revoke"),
                                         (1, "relative"), (1, "/tmp/../work"),
                                         (2, "/tmp//output"), (3, "-1"), (3, "01"),
                                         (3, "1" * 21), (4, "0"), (4, "true"), (4, "1.0")])
def test_physical_private_rename_rejects_noncanonical_arguments(tmp_path, physical_tools, field, value):
    work, staged, identity = rename_fixture(tmp_path)
    arguments = ["finalize", str(work), str(tmp_path), str(identity.st_dev), str(identity.st_ino)]
    arguments[field] = value
    result = subprocess.run([str(physical_tools[0]), *arguments], capture_output=True, timeout=5)
    assert result.returncode == 125 and staged.exists() and not (tmp_path / "out").exists()


def test_terminal_source_keeps_notification_handlers_until_process_exit():
    source = embedded_go_source().decode()
    assert source.count("signal.Notify(") == 1
    assert source.count("signal.Ignore(") == 1
    assert "signal.Ignore(syscall.SIGPIPE)" in source
    assert not any(token in source for token in ("signal.Stop(", "signal.Reset(", "close(notifications)",
                                                '"os/exec"', "syscall.ForkExec", "go func("))
    assert source.index("signal.Ignore(syscall.SIGPIPE)") < source.index("t.mayHavePublished = true")
    assert source.count("syscall.Write(") == 1
    assert "O_NONBLOCK" in source and 'syscall.Open("/proc/self/fd/2"' in source
    shell = (HELPER / "build.sh").read_text().split("# END_KRB5_WORKER_FUNCTIONS\n", 1)[1]
    assert "publication_started" not in shell and "build_success" not in shell
    assert '"$rename_utility" revoke' not in shell and '"$rename_utility" publish' not in shell


@pytest.mark.parametrize("stage", ["after-notify", "before-publish"])
@pytest.mark.parametrize("notification", CANCEL_SIGNALS)
def test_physical_terminal_prepublication_cancel_never_publishes(tmp_path, physical_tools, stage, notification):
    with terminal_fixture(tmp_path, physical_tools, stage, shell=True) as terminal:
        terminal.ready(stage)
        terminal.process.send_signal(notification)
        terminal.recorded(stage, 1)
        assert not terminal.output.exists()
        terminal.release(stage)
        terminal.finish(128 + notification)
        assert not terminal.output.exists() and (terminal.work / "completed-output").is_dir()
        assert not (terminal.work / "rejected-output").exists()


@pytest.mark.parametrize("inherit_ignore", [False, True], ids=["bootstrap-control", "naive-ignore-later-red"])
def test_physical_terminal_first_main_term_dies_before_publication(tmp_path, physical_tools, inherit_ignore):
    def inherited_disposition():
        if inherit_ignore:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)

    with terminal_fixture(tmp_path, physical_tools, "before-notify", preexec_fn=inherited_disposition,
                          extra_env={"SHADAI_KRB5_TEST_IGNORE_LATER": "yes" if inherit_ignore else "no"}) as terminal:
        # This instruments first main, after runtime startup, not the earlier
        # initsig interval. The separately captured pinned SDK explains that path.
        terminal.ready("before-notify")
        terminal.process.send_signal(signal.SIGTERM)
        terminal.finish(-signal.SIGTERM)
        assert not terminal.output.exists() and (terminal.work / "completed-output").is_dir()


@pytest.mark.parametrize("stage", ["failure-frozen", "before-revoke", "before-diagnostic"])
def test_physical_terminal_frozen_failure_survives_queued_signal_storm(tmp_path, physical_tools, stage):
    with terminal_fixture(tmp_path, physical_tools, "after-publish," + stage, shell=True) as terminal:
        terminal.ready("after-publish")
        if stage == "before-diagnostic":
            terminal.output.rename(terminal.work / "owned-moved-by-fixture")
            terminal.output.mkdir()
            (terminal.output / "sentinel").write_bytes(b"DO_NOT_TOUCH")
        terminal.process.send_signal(signal.SIGTERM)
        terminal.recorded("after-publish", 1)
        terminal.release("after-publish")
        terminal.ready(stage)
        for notification in CANCEL_SIGNALS:
            terminal.process.send_signal(notification)
        terminal.recorded(stage, 3)
        for _ in range(3):
            for notification in CANCEL_SIGNALS:
                terminal.process.send_signal(notification)
        terminal.release(stage)
        _, stderr = terminal.finish(143)
        if stage == "before-diagnostic":
            assert (terminal.output / "sentinel").read_bytes() == b"DO_NOT_TOUCH"
            assert stderr == b"Owned krb5 publication cleanup refused\n"
        else:
            assert not terminal.output.exists()
            assert (terminal.work / "rejected-output").stat().st_ino == terminal.identity.st_ino


def test_physical_terminal_postcommit_notifications_cannot_change_success(tmp_path, physical_tools):
    with terminal_fixture(tmp_path, physical_tools, "commit", shell=True) as terminal:
        terminal.ready("commit")
        for notification in CANCEL_SIGNALS:
            terminal.process.send_signal(notification)
        terminal.recorded("commit", 3)
        for _ in range(3):
            for notification in CANCEL_SIGNALS:
                terminal.process.send_signal(notification)
        terminal.release("commit")
        terminal.finish(0)
        assert terminal.output.stat().st_ino == terminal.identity.st_ino
        assert not (terminal.work / "rejected-output").exists()


@pytest.mark.parametrize("boundary", ["switch", "after-observe", "exec-gap"])
@pytest.mark.parametrize("notification", CANCEL_SIGNALS)
def test_physical_terminal_shell_signal_windows_have_no_publication(
        tmp_path, physical_tools, boundary, notification):
    barrier = ('  printf "%s\\n" "$$" > "$work/terminal-shell.fixture"\n'
               '  while test ! -f "$work/terminal-shell.release"; do\n'
               '    if test "$cancel_status" -ne 0; then '
               'printf "%s\\n" "$cancel_status" > "$work/terminal-cancel.fixture"; fi\n'
               '  done\n')
    if boundary == "switch":
        needle = "  trap 'terminal_cancel 129' HUP\n"
        replacement = needle + barrier
    elif boundary == "after-observe":
        needle = "  observe_cancel\n  trap - EXIT\n"
        replacement = "  observe_cancel\n" + barrier + "  trap - EXIT\n"
    else:
        needle = "  # Both execs retain the controller PID. A bootstrap death cannot leave /out.\n"
        replacement = barrier + needle
    with terminal_fixture(tmp_path, physical_tools, "before-notify", shell=True,
                          mutations=[(needle, replacement)]) as terminal:
        assert int(wait_record(terminal.work / "terminal-shell.fixture")) == terminal.process.pid
        terminal.process.send_signal(notification)
        # INT/TERM are still record-only at the middle of the trap switch;
        # observe the actual trap result before permitting the switch to finish.
        if boundary == "switch" and notification != signal.SIGHUP:
            assert wait_record(terminal.work / "terminal-cancel.fixture") == str(128 + notification)
            (terminal.work / "terminal-shell.release").touch()
        terminal.finish(128 + notification)
        assert not terminal.output.exists() and not terminal.path("before-notify", "ready").exists()
        for record in terminal.work.glob("phase-*.ready"):
            assert process_identity(int(record.read_text())) is None


def test_physical_terminal_switch_preserves_recorded_term_over_later_hup(tmp_path, physical_tools):
    needle = "  trap 'terminal_cancel 129' HUP\n"
    replacement = '''  printf "%s\\n" "$$" > "$work/first.fixture"
  while test ! -f "$work/first.release"; do
    if test "$cancel_status" -ne 0; then printf "%s\\n" "$cancel_status" > "$work/recorded.fixture"; fi
  done
''' + needle + '''  printf "%s\\n" "$$" > "$work/second.fixture"
  while :; do :; done
'''
    with terminal_fixture(tmp_path, physical_tools, "before-notify", shell=True,
                          mutations=[(needle, replacement)]) as terminal:
        assert int(wait_record(terminal.work / "first.fixture")) == terminal.process.pid
        terminal.process.send_signal(signal.SIGTERM)
        assert wait_record(terminal.work / "recorded.fixture") == "143"
        (terminal.work / "first.release").touch()
        assert int(wait_record(terminal.work / "second.fixture")) == terminal.process.pid
        terminal.process.send_signal(signal.SIGHUP)
        terminal.finish(143)
        assert not terminal.output.exists() and not terminal.path("before-notify", "ready").exists()


def test_physical_terminal_phase_failure_prevents_exec_and_preserves_seven(tmp_path, physical_tools):
    with terminal_fixture(tmp_path, physical_tools, "before-notify", shell=True, phase_status=7) as terminal:
        terminal.finish(7)
        assert not terminal.path("before-notify", "ready").exists() and not terminal.output.exists()
        for record in terminal.work.glob("phase-*.ready"):
            assert process_identity(int(record.read_text())) is None


@pytest.mark.parametrize("pipe_state", ["full", "broken"])
def test_physical_terminal_diagnostic_pipe_cannot_block_or_replace_status(tmp_path, physical_tools, pipe_state):
    import fcntl

    read_fd, write_fd = os.pipe()
    initial_flags = fcntl.fcntl(write_fd, fcntl.F_GETFL)
    try:
        if pipe_state == "full":
            fcntl.fcntl(write_fd, fcntl.F_SETFL, initial_flags | os.O_NONBLOCK)
            while True:
                try:
                    os.write(write_fd, b"x" * 4096)
                except BlockingIOError:
                    break
            fcntl.fcntl(write_fd, fcntl.F_SETFL, initial_flags)
        with terminal_fixture(tmp_path, physical_tools, "after-publish", stderr=write_fd) as terminal:
            terminal.ready("after-publish")  # The diagnostic descriptor is prepared already.
            if pipe_state == "broken":
                os.close(read_fd)
                read_fd = -1
            terminal.output.rename(terminal.work / "owned-moved-by-fixture")
            terminal.output.mkdir()
            (terminal.output / "sentinel").write_bytes(b"DO_NOT_TOUCH")
            terminal.process.send_signal(signal.SIGTERM)
            terminal.recorded("after-publish", 1)
            terminal.release("after-publish")
            terminal.finish(143)
            assert fcntl.fcntl(write_fd, fcntl.F_GETFL) == initial_flags
            assert (terminal.output / "sentinel").read_bytes() == b"DO_NOT_TOUCH"
    finally:
        if read_fd >= 0:
            os.close(read_fd)
        os.close(write_fd)


def test_physical_terminal_unavailable_diagnostic_refuses_before_publication(tmp_path, physical_tools):
    work, staged, identity = rename_fixture(tmp_path)
    # A missing std-FD can be repaired during Go runtime startup. Deny actual
    # open/openat syscalls instead, keeping inherited stderr valid and proving
    # the fixed diagnostic reference cannot be opened by application main.
    def deny_open():
        class Instruction(ctypes.Structure):
            _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                        ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]

        class Program(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.POINTER(Instruction))]

        numbers = {"x86_64": (2, 257, 437), "aarch64": (56, 437)}[platform.machine()]
        items = [Instruction(0x20, 0, 0, 0)]
        for number in numbers:
            items.extend([Instruction(0x15, 0, 1, number), Instruction(0x06, 0, 0, 0x00050000 | 13)])
        items.append(Instruction(0x06, 0, 0, 0x7FFF0000))
        instructions = (Instruction * len(items))(*items)
        program = Program(len(items), instructions)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.prctl(22, 2, ctypes.byref(program), 0, 0) != 0:
            os._exit(124)

    result = run_rename(physical_tools[0], "finalize", work, tmp_path, identity,
                        preexec_fn=deny_open)
    assert result.returncode == 125 and staged.stat().st_ino == identity.st_ino
    assert not (tmp_path / "out").exists()
