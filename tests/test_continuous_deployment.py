"""Linux container credential and optional deployment invariants; synthetic files only."""

import os
import stat
from pathlib import Path

import pytest
import yaml

from shadai.utils import collector_credentials as credentials

ROOT = Path(__file__).resolve().parents[1]


def test_optional_collectors_never_receive_central_credentials():
    deployment = yaml.safe_load((ROOT / "docker-compose.telemetry.yml").read_text())
    base = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    assert not set(deployment["secrets"]) & set(base["secrets"])
    for name, service in deployment["services"].items():
        assert not service.get("environment")
        assert service["build"]["dockerfile"] == "docker/Dockerfile.collector"
        assert service["read_only"] and service["cap_drop"] == ["ALL"]
        assert service["security_opt"] == ["no-new-privileges:true"]
        if name.endswith("-prepare"):
            assert service["network_mode"] == "none"
            assert service["user"] == "0:0"
            assert set(service["cap_add"]) == {"CHOWN", "DAC_OVERRIDE"}
        else:
            assert service["user"] == "10001:10001"
            assert not service.get("secrets")
            assert all(port.startswith("127.0.0.1:") for port in service.get("ports", []))
            assert "--allow-http-loopback" not in service["command"]
    assert "SHADAI_CONTINUOUS_API_URL" not in (ROOT / "docker-compose.yml").read_text()


def test_kubernetes_private_subpaths_recreate_and_restricted_security():
    documents = list(yaml.safe_load_all((ROOT / "deploy/kubernetes/continuous/workloads.yaml").read_text()))
    deployments = [item for item in documents if item["kind"] == "Deployment"]
    assert len(deployments) == 3
    claims = set()
    for item in deployments:
        assert item["spec"]["replicas"] == 1 and item["spec"]["strategy"]["type"] == "Recreate"
        pod = item["spec"]["template"]["spec"]
        assert pod["securityContext"]["runAsUser"] == 10001
        assert pod["securityContext"]["fsGroupChangePolicy"] == "OnRootMismatch"
        assert not pod["automountServiceAccountToken"]
        for container in pod["initContainers"] + pod["containers"]:
            assert container["image"] == "open-shadow-ai-collector:local"
            security = container["securityContext"]
            assert security["capabilities"]["drop"] == ["ALL"] and not security["allowPrivilegeEscalation"]
            assert security["readOnlyRootFilesystem"]
            assert not container.get("envFrom")
        assert pod["containers"][0]["volumeMounts"][0]["subPath"] == "private"
        assert all(mount["name"] != "inputs" for mount in pod["containers"][0]["volumeMounts"])
        claims.add(pod["volumes"][0]["persistentVolumeClaim"]["claimName"])
        assert pod["volumes"][1]["secret"]["defaultMode"] == 0o440
    assert len(claims) == 3


def test_declared_application_example_is_public_empty_and_disabled():
    import json

    assert json.loads((ROOT / "deploy/config/continuous/declared-applications.empty.json").read_text()) == {
        "version": 1,
        "applications": [],
    }


@pytest.fixture
def private_input(tmp_path):
    if os.name != "posix":
        pytest.skip("Linux container helper; POSIX ownership/dir_fd semantics required")
    source = tmp_path / "input"
    source.write_bytes(b"synthetic-exact-key-0123456789\n")
    output = tmp_path / "private"

    def prepare():
        credentials.prepare(output, {"api-key": source}, uid=os.getuid(), gid=os.getgid())
        return output / "credentials/api-key"

    return source, output, prepare


def test_exact_bytes_private_modes_idempotence_and_atomic_rotation(private_input):
    source, output, prepare = private_input
    destination = prepare()
    before = destination.stat()
    assert destination.read_bytes() == source.read_bytes()
    assert stat.S_IMODE(before.st_mode) == 0o400
    for directory in (output, output / "credentials", output / "spool"):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert prepare().stat().st_ino == before.st_ino
    source.write_bytes(b"rotated-synthetic-key\n")
    prepare()
    assert destination.read_bytes() == source.read_bytes()
    assert destination.stat().st_ino != before.st_ino


@pytest.mark.parametrize("operation", ["create", "rotate"])
def test_restrictive_umask_cannot_remove_owner_read_on_new_credential(private_input, operation):
    source, _, prepare = private_input
    destination = prepare()
    if operation == "create":
        destination.unlink()
    else:
        source.write_bytes(b"rotated-synthetic-key-under-restrictive-umask")
    previous_umask = os.umask(0o777)
    try:
        prepare()
    finally:
        os.umask(previous_umask)
    assert stat.S_IMODE(destination.stat().st_mode) == 0o400
    assert destination.read_bytes() == source.read_bytes()


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "broad", "directory", "owner"])
def test_unsafe_existing_credentials_are_never_repaired(private_input, kind):
    source, output, prepare = private_input
    destination = prepare()
    if kind == "symlink":
        destination.unlink()
        destination.symlink_to(source)
    elif kind == "hardlink":
        os.link(destination, output / "linked")
    elif kind == "broad":
        destination.chmod(0o440)
    elif kind == "directory":
        destination.unlink()
        destination.mkdir()
    elif os.getuid() == 0:
        os.chown(destination, 10002, 10002)
    else:
        pytest.skip("Ownership mutation requires the isolated root init proof")
    source.write_bytes(b"new-key")
    with pytest.raises((OSError, credentials.CredentialPreparationError)):
        prepare()


@pytest.mark.parametrize("kind", ["private-broad", "private-symlink", "ancestor-symlink", "spool-broad"])
def test_unsafe_directories_are_never_repaired(private_input, kind, tmp_path):
    source, output, prepare = private_input
    if kind == "private-broad":
        output.mkdir(mode=0o755)
    elif kind == "private-symlink":
        output.symlink_to(tmp_path, target_is_directory=True)
    elif kind == "ancestor-symlink":
        link = tmp_path / "link"
        link.symlink_to(tmp_path, target_is_directory=True)
        with pytest.raises(OSError):
            credentials.prepare(link / "private", {"api-key": source}, uid=os.getuid(), gid=os.getgid())
        return
    else:
        prepare()
        (output / "spool").chmod(0o770)
    with pytest.raises((OSError, credentials.CredentialPreparationError)):
        prepare()


@pytest.mark.parametrize("size", [0, 4097])
def test_empty_and_oversize_inputs_fail(private_input, size):
    source, output, prepare = private_input
    source.write_bytes(b"x" * size)
    with pytest.raises(credentials.CredentialPreparationError):
        prepare()
    assert not (output / "credentials/api-key").exists()


def test_trusted_readonly_kubernetes_projection_is_supported(private_input):
    source, output, _ = private_input
    link = source.parent / "projected-key"
    link.symlink_to(source)
    credentials.prepare(output, {"api-key": link}, uid=os.getuid(), gid=os.getgid())
    assert (output / "credentials/api-key").read_bytes() == source.read_bytes()


def test_short_writes_are_completed(private_input, monkeypatch):
    source, _, prepare = private_input
    write = os.write
    monkeypatch.setattr(credentials.os, "write", lambda descriptor, value: write(descriptor, value[:2]))
    assert prepare().read_bytes() == source.read_bytes()


def test_setgid_volume_root_does_not_broaden_new_private_directories(private_input):
    source, output, prepare = private_input
    output.parent.chmod(0o2770)
    prepare()
    assert stat.S_IMODE(output.parent.stat().st_mode) == 0o2770
    for directory in (output, output / "credentials", output / "spool"):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert (output / "credentials/api-key").read_bytes() == source.read_bytes()


def test_concurrent_initializers_serialize_without_rewriting_equal_keys(private_input):
    from concurrent.futures import ThreadPoolExecutor

    source, _, prepare = private_input
    destination = prepare()
    inode = destination.stat().st_ino
    with ThreadPoolExecutor(max_workers=4) as executor:
        outputs = list(executor.map(lambda _: prepare().read_bytes(), range(12)))
    assert outputs == [source.read_bytes()] * 12
    assert destination.stat().st_ino == inode


@pytest.mark.parametrize("name", ["../api-key", "", ".", "API_KEY"])
def test_credential_names_cannot_escape_private_directory(private_input, name):
    source, output, _ = private_input
    with pytest.raises(credentials.CredentialPreparationError):
        credentials.prepare(output, {name: source}, uid=os.getuid(), gid=os.getgid())
    assert not list((output / "credentials").iterdir())


@pytest.mark.parametrize("failure", ["zero-write", "file-sync"])
def test_partial_rotation_failure_retains_old_key_and_removes_temporary(private_input, monkeypatch, failure):
    source, output, prepare = private_input
    destination = prepare()
    previous = destination.read_bytes()
    source.write_bytes(b"new-synthetic-key")
    if failure == "zero-write":
        monkeypatch.setattr(credentials.os, "write", lambda *_: 0)
    else:
        monkeypatch.setattr(credentials.os, "fsync", lambda *_: (_ for _ in ()).throw(OSError()))
    with pytest.raises((OSError, credentials.CredentialPreparationError)):
        prepare()
    assert destination.read_bytes() == previous
    assert sorted(path.name for path in (output / "credentials").iterdir()) == ["api-key"]


def test_failed_rotation_before_replace_preserves_old_file(private_input, monkeypatch):
    source, output, prepare = private_input
    destination = prepare()
    old = destination.read_bytes()
    source.write_bytes(b"rotated-key")
    monkeypatch.setattr(credentials.os, "replace", lambda *args, **kwargs: (_ for _ in ()).throw(OSError()))
    with pytest.raises(OSError):
        prepare()
    assert destination.read_bytes() == old
    assert sorted(path.name for path in (output / "credentials").iterdir()) == ["api-key"]


def test_after_replace_directory_fsync_failure_reports_uncertain(private_input, monkeypatch):
    source, _, prepare = private_input
    destination = prepare()
    source.write_bytes(b"rotated-key")
    sync = os.fsync

    def fail_directory(descriptor):
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError("synthetic directory sync failure")
        return sync(descriptor)

    monkeypatch.setattr(credentials.os, "fsync", fail_directory)
    with pytest.raises(OSError):
        prepare()
    assert destination.read_bytes() == b"rotated-key"


def test_cli_errors_do_not_disclose_path_or_content(tmp_path, capsys):
    path = tmp_path / "PRIVATE-SYNTHETIC-SECRET"
    assert credentials.main(["--directory", str(path), "--credential", "bad"]) == 1
    captured = capsys.readouterr()
    assert captured.err == "collector_private_state_preparation_failed\n" and not captured.out
