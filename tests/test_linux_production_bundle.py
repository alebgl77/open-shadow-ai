"""Linux filesystem and offline boundaries, using synthetic public fixtures only."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import socket
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from shadai.deploy import production as producer
from shadai.deploy import production_control as control

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux ownership/dirfd proof required")


def fail(*_args, **_kwargs):
    raise AssertionError("Forbidden side effect")


@pytest.fixture
def conf():
    return {**control.DRAFT_CONFIG, "deployment_id": "synthetic-install",
            "public_host": "console.example.org", "zscaler_host": "zscaler.example.org",
            "netskope_origin": "https://tenant.example.org"}


@pytest.fixture
def repository(tmp_path):
    path = tmp_path / "repo"
    path.mkdir(mode=0o700)
    for args in (["init", "--quiet"], ["config", "user.name", "Synthetic Test"],
                 ["config", "user.email", "synthetic@example.invalid"]):
        subprocess.run(["git", "-C", str(path), *args], check=True, stdout=subprocess.DEVNULL)
    (path / "public.txt").write_bytes(b"public committed bytes\n")
    (path / "catalog/builtin").mkdir(parents=True)
    (path / "catalog/builtin/synthetic.yaml").write_text(
        "id: synthetic-ai\ncanonical_name: Synthetic AI\ncategory: chatbot\nsignatures: {}\n")
    (path / ".gitignore").write_text("secrets/\n.env\nignored.key\n")
    subprocess.run(["git", "-C", str(path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "--quiet", "-m", "synthetic"], check=True)
    (path / "secrets").mkdir()
    (path / "secrets/canary.txt").write_text("CANARY_NEVER_ARCHIVE")
    (path / ".env").write_text("CANARY_NEVER_ARCHIVE")
    (path / "ignored.key").write_text("CANARY_NEVER_ARCHIVE")
    (path / "untracked.txt").write_text("CANARY_NEVER_ARCHIVE")
    return path


@pytest.fixture
def fake_renderer(monkeypatch):
    from shadai.deploy import production_compose

    def render(conf, revision, source_root):
        assert source_root.name == "source" and (source_root / "public.txt").is_file()
        files = {"compose.production.json": json.dumps({"name": conf["deployment_id"], "services": {}}),
                 "nginx/production.conf": "# public synthetic config\n",
                 "config/shadai.yaml": "tenant_id: synthetic\n", "config/sources.yaml": "sources: []\n"}
        if conf["declared_applications"]:
            files["config/declared-applications.json"] = control.json_bytes(
                {"version": 1, "applications": conf["declared_applications"]})
        return files
    monkeypatch.setattr(production_compose, "render", render)


@pytest.fixture
def kit(tmp_path, repository, fake_renderer, conf):
    config = tmp_path / "public-config.json"
    config.write_bytes(control.json_bytes(conf))
    config.chmod(0o600)
    output = tmp_path / "kit"
    producer.prepare(repository, output, config)
    return output


def seed_inputs(kit, stage):
    if stage == "core":
        for name in control.CORE_SECRETS:
            path = kit / "secrets" / (name + ".txt")
            path.write_bytes(b"SYNTHETIC_METADATA_ONLY\n")
            path.chmod(0o444)
        chain = kit / "secrets/tls/fullchain.pem"
        chain.write_bytes(b"SYNTHETIC_CERTIFICATE_METADATA_ONLY\n")
        chain.chmod(0o644)
        key = kit / "secrets/tls/privatekey.pem"
        key.write_bytes(b"SYNTHETIC_PRIVATE_KEY_METADATA_ONLY\n")
        key.chmod(0o400)
        if os.geteuid() != 0:
            pytest.skip("UID101 ownership proof requires isolated root test container")
        os.chown(key, 101, 101)
    else:
        for name in control.COLLECTOR_SECRETS:
            path = kit / "secrets/continuous" / name
            path.write_bytes(b"SYNTHETIC_METADATA_ONLY\n")
            path.chmod(0o400)


def forbid_offline_effects(monkeypatch, *, git_allowed=False):
    monkeypatch.setattr(socket, "socket", fail)
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(socket, "create_connection", fail)
    if not git_allowed:
        monkeypatch.setattr(subprocess, "Popen", fail)
        monkeypatch.setattr(subprocess, "run", fail)
    else:
        original = subprocess.Popen

        def guarded(command, *args, **kwargs):
            assert Path(command[0]).name == "git"
            assert kwargs["env"]["GIT_CONFIG_GLOBAL"] == "/dev/null"
            assert "COMPOSE_FILE" not in kwargs["env"]
            return original(command, *args, **kwargs)
        monkeypatch.setattr(subprocess, "Popen", guarded)
        monkeypatch.setattr(subprocess, "run", fail)


def test_prepare_exact_tracked_snapshot_private_and_offline(tmp_path, repository, fake_renderer, monkeypatch):
    before = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD"]).decode().strip()
    forbid_offline_effects(monkeypatch, git_allowed=True)
    output = tmp_path / "new-kit"
    manifest = producer.prepare(repository, output)
    assert manifest["source_revision"] == before
    assert (output / "source/public.txt").read_bytes() == b"public committed bytes\n"
    assert not (output / "source/.git").exists()
    assert not any(b"CANARY_NEVER_ARCHIVE" in path.read_bytes() for path in output.rglob("*") if path.is_file())
    assert stat.S_IMODE(output.stat().st_mode) == 0o700
    assert stat.S_IMODE((output / "source/public.txt").stat().st_mode) == 0o644
    assert not any(path.is_file() for path in (output / "secrets").rglob("*"))
    with pytest.raises(control.KitError, match="configuration_required"):
        control.validate_bundle(output)


@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077, 0o777])
def test_prepare_restores_umask(tmp_path, repository, fake_renderer, umask):
    previous = os.umask(umask)
    try:
        output = tmp_path / "private-kit"
        producer.prepare(repository, output)
        observed = os.umask(umask)
        assert observed == umask
        assert stat.S_IMODE(output.stat().st_mode) == 0o700
        assert stat.S_IMODE((output / "secrets").stat().st_mode) == 0o700
        assert stat.S_IMODE((output / "config/shadai.yaml").stat().st_mode) == 0o644
    finally:
        os.umask(previous)


@pytest.mark.parametrize("kind", ["empty", "file", "symlink", "hardlink", "dangling"])
def test_existing_output_never_overwritten(tmp_path, repository, fake_renderer, kind):
    output = tmp_path / "existing"
    sentinel = tmp_path / "sentinel"
    sentinel.write_bytes(b"DO_NOT_TOUCH")
    if kind == "empty":
        output.mkdir()
    elif kind == "file":
        output.write_bytes(b"DO_NOT_TOUCH")
    elif kind == "hardlink":
        os.link(sentinel, output)
    else:
        output.symlink_to(sentinel if kind == "symlink" else tmp_path / "absent")
    with pytest.raises(FileExistsError):
        producer.prepare(repository, output)
    assert sentinel.read_bytes() == b"DO_NOT_TOUCH"


@pytest.mark.parametrize("kind", ["writable", "symlink"])
def test_unsafe_parent_refused(tmp_path, repository, fake_renderer, kind):
    actual = tmp_path / "actual"
    actual.mkdir(mode=0o700)
    if kind == "writable":
        parent = actual
        parent.chmod(0o777)
    else:
        parent = tmp_path / "link"
        parent.symlink_to(actual, target_is_directory=True)
    with pytest.raises((OSError, control.KitError)):
        producer.prepare(repository, parent / "new")
    assert list(actual.iterdir()) == []


@pytest.mark.parametrize("change", [
    {"unknown": "CANARY_SECRET"}, {"version": True}, {"public_host": "127.0.0.1"},
    {"public_host": "UPPER.example.org"}, {"public_host": "a.example.org\nmalicious"},
    {"zscaler_host": "console.example.org"}, {"netskope_origin": "https://name:secret@example.org"},
    {"netskope_origin": "https://tenant.example.org/path"}, {"netskope_origin": "https://tenant.example.org?x=y"},
    {"netskope_origin": "https://127.0.0.1"}, {"netskope_origin": "https://tenant.example.org:444"},
    {"netskope_start_epoch": True}, {"netskope_start_epoch": 0}, {"tenant_id": "default"},
    {"tenant_id": "00000000-0000-0000-0000-000000000000"}, {"deployment_id": "--project-directory"},
    {"netskope_collector_id": "$(touch /tmp/pwned)"}, {"edge_subnet": "0.0.0.0/24"},
    {"edge_subnet": "172.30.0.0/16"}, {"edge_api_ip": "172.30.0.2"}, {"edge_tls_ip": "172.31.0.4"},
    {"edge_frontend_ip": "172.30.0.0"}, {"edge_tls_ip": "172.30.0.255"},
    {"use_core_ca": "true"}, {"use_netskope_ca": 1}, {"declared_applications": [{}]},
])
def test_configuration_rejects_injection_and_invalid_inputs(conf, change):
    with pytest.raises(control.KitError, match="^invalid_configuration$") as caught:
        control.validate_config({**conf, **change})
    assert "CANARY" not in str(caught.value)


@pytest.mark.parametrize("raw", [b'{"version":1,"version":1}', b'{"x":NaN}', b'{"x":Infinity}', b'\xff'])
def test_duplicate_nonfinite_and_non_utf8_json_refused(raw):
    with pytest.raises(control.KitError, match="invalid_json"):
        control.parse_json(raw)


@pytest.mark.parametrize("stage", ["core", "collectors"])
def test_missing_stage_inputs_fail_and_no_process_or_network(kit, monkeypatch, stage):
    forbid_offline_effects(monkeypatch)
    with pytest.raises(FileNotFoundError):
        control.validate_bundle(kit, stage=stage)


@pytest.mark.parametrize("stage", ["core", "collectors"])
def test_checks_never_open_secret_or_ca_contents(kit, monkeypatch, stage):
    seed_inputs(kit, stage)
    original = os.open

    def guarded(name, flags, *args, **kwargs):
        if not flags & os.O_DIRECTORY:
            assert str(name) not in {*control.COLLECTOR_SECRETS, *(x + ".txt" for x in control.CORE_SECRETS),
                                     "fullchain.pem", "privatekey.pem", "core-ca.pem", "netskope-ca.pem"}
        return original(name, flags, *args, **kwargs)
    monkeypatch.setattr(os, "open", guarded)
    forbid_offline_effects(monkeypatch)
    assert control.validate_bundle(kit, stage=stage)["configured"] is True


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "world_write", "empty", "foreign_owner"])
def test_secret_metadata_negative_controls(kit, kind):
    seed_inputs(kit, "collectors")
    target = kit / "secrets/continuous/netskope-api-key"
    if kind == "world_write":
        target.chmod(0o666)
    elif kind == "foreign_owner":
        if os.geteuid() != 0:
            pytest.skip("requires isolated root test container")
        os.chown(target, 10002, 10002)
    else:
        target.unlink()
        if kind == "symlink":
            target.symlink_to(kit / "source/public.txt")
        elif kind == "hardlink":
            os.link(kit / "secrets/continuous/zscaler-api-key", target)
        elif kind == "fifo":
            os.mkfifo(target, 0o400)
        else:
            target.touch(mode=0o400)
    with pytest.raises((OSError, control.KitError)):
        control.validate_bundle(kit, stage="collectors")


@pytest.mark.parametrize("kind", ["changed", "untracked", "symlink", "hardlink", "fifo", "writable_directory"])
def test_immutable_public_tree_fails_closed(kit, kind):
    target = kit / "source/public.txt"
    if kind == "changed":
        target.write_text("altered")
    elif kind == "untracked":
        (kit / "source/untracked.txt").write_text("additional build input")
    elif kind == "writable_directory":
        (kit / "source").chmod(0o777)
    else:
        target.unlink()
        if kind == "symlink":
            target.symlink_to(kit / "compose.env")
        elif kind == "hardlink":
            os.link(kit / "compose.env", target)
        else:
            os.mkfifo(target)
    with pytest.raises((OSError, control.KitError)):
        control.validate_bundle(kit, require_inputs=False)


def test_relocation_and_ignored_dotenv_preserve_integrity(kit, tmp_path, monkeypatch):
    (kit / ".env").write_text("COMPOSE_FILE=/tmp/hostile\nDOCKER_HOST=tcp://hostile:1234\n")
    (kit / ".env").chmod(0o600)
    relocated = tmp_path / "moved kit"
    kit.rename(relocated)
    forbid_offline_effects(monkeypatch)
    assert control.validate_bundle(relocated, require_inputs=False)["config"]["deployment_id"] == "synthetic-install"


@pytest.mark.parametrize("path,kind", [("secrets/password.txt", "file"), (".env", "file"),
                                     ("private.pem", "file"), ("link", "symlink")])
def test_tracked_private_paths_and_links_refused_before_archive(repository, tmp_path, fake_renderer, path, kind):
    target = repository / path
    target.parent.mkdir(parents=True, exist_ok=True)
    if kind == "symlink":
        target.symlink_to("public.txt")
    else:
        target.write_text("CANARY_NEVER_ARCHIVE")
    subprocess.run(["git", "-C", str(repository), "add", "--force", path], check=True)
    subprocess.run(["git", "-C", str(repository), "commit", "--quiet", "-m", "unsafe fixture"], check=True)
    with pytest.raises(control.KitError):
        producer.prepare(repository, tmp_path / "not-created")
    assert not (tmp_path / "not-created").exists()


def test_git_export_ignore_cannot_change_exact_snapshot(repository, tmp_path, fake_renderer):
    (repository / ".gitattributes").write_text("public.txt export-ignore\n")
    subprocess.run(["git", "-C", str(repository), "add", ".gitattributes"], check=True)
    subprocess.run(["git", "-C", str(repository), "commit", "--quiet", "-m", "attribute fixture"], check=True)
    with pytest.raises(control.KitError, match="source_archive_mismatch"):
        producer.prepare(repository, tmp_path / "not-created")


def test_prepare_failure_retains_private_partial_without_completion(repository, tmp_path, fake_renderer, monkeypatch):
    from shadai.deploy import production_compose
    monkeypatch.setattr(production_compose, "render", fail)
    output = tmp_path / "partial"
    with pytest.raises(AssertionError):
        producer.prepare(repository, output)
    assert stat.S_IMODE(output.stat().st_mode) == 0o700
    assert not (output / "manifest.json").exists()
    with pytest.raises(FileExistsError):
        producer.prepare(repository, output)


def test_controller_command_trace_keeps_stages_and_preserves_volumes(kit, monkeypatch):
    manifest = control.validate_bundle(kit, require_inputs=False)
    monkeypatch.setattr(control, "validate_bundle", lambda *_args, **_kwargs: manifest)
    calls = []

    def compose(root, current, arguments, **kwargs):
        calls.append(arguments)
        if kwargs.get("capture"):
            return control.json_bytes([{"Service": x, "State": "running", "Health": "healthy"}
                                       for x in control.CORE if x != "migrate"])
        return 0
    monkeypatch.setattr(control, "_compose", compose)
    assert control.operate(kit, "build") == 0
    assert calls[-1] == ["build", *control.CORE]
    assert control.operate(kit, "core-start", legacy_writers_stopped=True) == 0
    core_calls = calls[1:]
    assert len(core_calls) == 3 and "--wait" not in core_calls[0]
    assert core_calls[1][0:3] == ["exec", "-T", "api"]
    assert "/app/entrypoint.py" in core_calls[1] and "reconcile" in core_calls[1]
    assert "--wait" in core_calls[2]
    assert not any("netskope" in x or "zscaler" in x for row in calls for x in row)
    calls.clear()
    assert control.operate(kit, "collectors-start") == 0
    assert len(calls) == 4
    assert calls[0][:4] == ["ps", "--all", "--format", "json"]
    assert calls[1][-1] == "netskope-prepare" and calls[2][-1] == "zscaler-prepare"
    assert all("--no-deps" in row for row in calls[1:])
    assert calls[3][-2:] == ["netskope-collector", "zscaler-collector"]
    assert "--no-build" in calls[3] and calls[3][calls[3].index("--pull") + 1] == "never"
    control.operate(kit, "core-stop")
    control.operate(kit, "collectors-stop")
    assert all(not ({"down", "prune", "--volumes", "-v"} & set(row)) for row in calls)
    assert "stop" in calls[-1] and "stop" in calls[-2]


def test_missing_legacy_writer_assertion_launches_nothing(kit, monkeypatch):
    manifest = control.validate_bundle(kit, require_inputs=False)
    monkeypatch.setattr(control, "validate_bundle", lambda *_args, **_kwargs: manifest)
    monkeypatch.setattr(control, "_compose", fail)
    with pytest.raises(control.KitError, match="legacy_writers_assertion_required"):
        control.operate(kit, "core-start")


def test_failed_preparer_never_starts_collectors(kit, monkeypatch):
    manifest = control.validate_bundle(kit, require_inputs=False)
    monkeypatch.setattr(control, "validate_bundle", lambda *_args, **_kwargs: manifest)
    monkeypatch.setattr(control, "_core_running", lambda *_args: None)
    calls = []

    def compose(_root, _manifest, arguments, **_kwargs):
        calls.append(arguments)
        return 7
    monkeypatch.setattr(control, "_compose", compose)
    assert control.operate(kit, "collectors-start") == 7
    assert len(calls) == 1 and calls[0][-1] == "netskope-prepare"


@pytest.mark.parametrize("rows", [[], [{"Service": "api", "State": "running", "Health": "unhealthy"}],
                                  [{"Service": "api", "State": "running", "Health": "healthy"}] * 2])
def test_core_health_inspection_fails_closed(kit, monkeypatch, rows):
    manifest = control.validate_bundle(kit, require_inputs=False)
    monkeypatch.setattr(control, "_compose", lambda *_args, **_kwargs: control.json_bytes(rows))
    with pytest.raises(control.KitError, match="core_not_running"):
        control._core_running(kit, manifest)


def test_docker_subprocess_argv_and_environment_ignore_injection(kit, monkeypatch):
    manifest = control.validate_bundle(kit, require_inputs=False)
    for key in ("COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_PROJECT_NAME", "DOCKER_CONTEXT", "DOCKER_HOST",
                "HTTP_PROXY", "NETSKOPE_API_KEY", "PYTHONPATH", "LD_PRELOAD"):
        monkeypatch.setenv(key, "CANARY_HOSTILE")
    recorded = []

    def popen(command, **kwargs):
        recorded.append((command, kwargs))
        return SimpleNamespace(returncode=0, stdout=None)
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(control, "_observe_exit", lambda _process: True)
    monkeypatch.setattr(control, "_reap_owned_group", lambda _process: 0)
    assert control._compose(kit, manifest, ["build", "api"]) == 0
    command, kwargs = recorded[0]
    assert "--env-file" in command and command[command.index("--env-file") + 1] == str(kit / "compose.env")
    assert "--file" in command and command[command.index("--file") + 1] == str(kit / "compose.production.json")
    assert command[:3] == ["docker", "--host", "unix:///var/run/docker.sock"]
    assert command[command.index("--project-name") + 1] == "shadai-synthetic-install"
    assert kwargs["start_new_session"] is True
    assert not kwargs.get("shell") and "CANARY_HOSTILE" not in json.dumps(kwargs["env"])


def test_nonlinux_fails_closed(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(control.KitError, match="linux_required"):
        control.linux_only()


def reseal_fixture_config(kit, conf):
    """Construct an internally consistent synthetic fixture, never an operator workflow."""
    normalized = control.validate_config(conf)
    raw = control.json_bytes(normalized)
    (kit / "config/production.json").write_bytes(raw)
    manifest = json.loads((kit / "manifest.json").read_bytes())
    manifest["config"] = normalized
    manifest["files"]["config/production.json"] = hashlib.sha256(raw).hexdigest()
    (kit / "manifest.json").write_bytes(control.json_bytes(manifest))


@pytest.mark.parametrize("field,name", [("use_core_ca", "core-ca.pem"), ("use_netskope_ca", "netskope-ca.pem")])
def test_optional_ca_metadata_only_and_relevant_stage(kit, conf, monkeypatch, field, name):
    reseal_fixture_config(kit, {**conf, field: True})
    seed_inputs(kit, "collectors")
    with pytest.raises(FileNotFoundError):
        control.validate_bundle(kit, stage="collectors")
    target = kit / "certificates" / name
    target.write_bytes(b"SYNTHETIC_CA_METADATA_ONLY")
    target.chmod(0o644)
    original = os.open

    def guarded(path, flags, *args, **kwargs):
        assert str(path) != name or flags & os.O_DIRECTORY
        return original(path, flags, *args, **kwargs)
    monkeypatch.setattr(os, "open", guarded)
    forbid_offline_effects(monkeypatch)
    assert control.validate_bundle(kit, stage="collectors")["configured"]
    target.chmod(0o666)
    with pytest.raises(control.KitError, match="unsafe_input_file"):
        control.validate_bundle(kit, stage="collectors")


def declared_rule(**changes):
    return {"parser_version": "netskope-application-v1", "source_type": "casb",
            "reported_name": "Synthetic Report", "catalog_item_id": "synthetic-ai", **changes}


@pytest.mark.parametrize("rules", [
    [declared_rule(), declared_rule()], [declared_rule(parser_version="unknown")],
    [declared_rule(source_type="proxy")], [declared_rule(reported_name="a\nb")],
    [declared_rule(catalog_item_id="x" * 101)], [declared_rule(reported_name="x" * 2049)],
    [declared_rule(unrecognized="no")], [declared_rule()] * 257,
    [declared_rule(reported_name="x" * 1024 + str(i)) for i in range(64)],
])
def test_declared_application_schema_matches_server_fail_closed(conf, rules):
    with pytest.raises(control.KitError, match="invalid_configuration"):
        control.validate_config({**conf, "declared_applications": rules})


def test_mapping_resolves_frozen_public_catalog_offline(tmp_path, repository, fake_renderer, conf, monkeypatch):
    conf["declared_applications"] = [declared_rule()]
    configuration = tmp_path / "mapping-public.json"
    configuration.write_bytes(control.json_bytes(conf))
    configuration.chmod(0o600)
    forbid_offline_effects(monkeypatch, git_allowed=True)
    output = tmp_path / "mapped-kit"
    producer.prepare(repository, output, configuration)
    assert control.validate_bundle(output, require_inputs=False)["config"]["declared_applications"] == [declared_rule()]
    assert stat.S_IMODE((output / "config/declared-applications.json").stat().st_mode) == 0o644


def test_mapping_unknown_frozen_catalog_reference_refused(tmp_path, repository, fake_renderer, conf):
    conf["declared_applications"] = [declared_rule(catalog_item_id="absent")]
    configuration = tmp_path / "mapping-public.json"
    configuration.write_bytes(control.json_bytes(conf))
    configuration.chmod(0o600)
    output = tmp_path / "invalid-map"
    with pytest.raises(control.KitError, match="invalid_configuration"):
        producer.prepare(repository, output, configuration)
    assert not (output / "manifest.json").exists()


def test_manifest_cannot_direct_reads_to_operator_secrets(kit, monkeypatch):
    target = kit / "operator.key"
    target.write_text("CANARY_NEVER_READ")
    target.chmod(0o600)
    manifest = json.loads((kit / "manifest.json").read_bytes())
    manifest["files"]["operator.key"] = "0" * 64
    (kit / "manifest.json").write_bytes(control.json_bytes(manifest))
    original = os.open

    def guarded(path, flags, *args, **kwargs):
        assert str(path) != "operator.key"
        return original(path, flags, *args, **kwargs)
    monkeypatch.setattr(os, "open", guarded)
    with pytest.raises(control.KitError, match="invalid_manifest"):
        control.validate_bundle(kit, require_inputs=False)


@pytest.mark.parametrize("relative", ["../escape", "/absolute", "source/../secrets/key", "source/a\\b", "source/a:b"])
def test_manifest_traversal_and_ambiguous_names_rejected(kit, relative):
    manifest = json.loads((kit / "manifest.json").read_bytes())
    manifest["files"][relative] = "0" * 64
    (kit / "manifest.json").write_bytes(control.json_bytes(manifest))
    with pytest.raises(control.KitError):
        control.validate_bundle(kit, require_inputs=False)


def test_bounded_git_output_and_public_json(repository):
    with pytest.raises(control.KitError, match="git_limit_exceeded"):
        producer._git(repository, ["ls-tree", "-r", "HEAD"], limit=1)
    with pytest.raises(control.KitError, match="invalid_json"):
        control.parse_json(b" " * (control.MAX_JSON_BYTES + 1))


def test_source_commit_frozen_when_head_changes(tmp_path, repository, fake_renderer, monkeypatch):
    original = producer._git
    old_revision = original(repository, ["rev-parse", "HEAD"], limit=128).decode().strip()
    changed = False

    def git(source, arguments, **kwargs):
        nonlocal changed
        result = original(source, arguments, **kwargs)
        if arguments[0] == "ls-tree" and not changed:
            changed = True
            (repository / "public.txt").write_text("newer committed source")
            subprocess.run(["git", "-C", str(repository), "add", "public.txt"], check=True)
            subprocess.run(["git", "-C", str(repository), "commit", "--quiet", "-m", "newer"], check=True)
        return result
    monkeypatch.setattr(producer, "_git", git)
    output = tmp_path / "frozen"
    manifest = producer.prepare(repository, output)
    assert manifest["source_revision"] == old_revision
    assert (output / "source/public.txt").read_bytes() == b"public committed bytes\n"


def test_reconciliation_failure_is_bounded_and_never_waits_ready(kit, monkeypatch):
    manifest = control.validate_bundle(kit, require_inputs=False)
    monkeypatch.setattr(control, "validate_bundle", lambda *_args, **_kwargs: manifest)
    monkeypatch.setattr(control.time, "sleep", lambda _delay: None)
    calls = []

    def compose(_root, _manifest, arguments, **_kwargs):
        calls.append(arguments)
        return 0 if arguments[0] == "up" else 9
    monkeypatch.setattr(control, "_compose", compose)
    assert control.operate(kit, "core-start", legacy_writers_stopped=True) == 9
    assert len(calls) == 31
    assert all("--wait" not in call for call in calls)


@pytest.mark.parametrize("kind", ["file", "symlink", "mode", "extra_directory"])
def test_docker_cli_configuration_is_private_empty_and_never_reads_user_config(kit, monkeypatch, kind):
    directory = control._docker_config_directory(kit)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert not list(directory.iterdir())
    if kind == "file":
        (directory.parent / "config.json").write_text('{"credsStore":"CANARY_NEVER_EXECUTE"}')
    elif kind == "mode":
        directory.chmod(0o777)
    elif kind == "extra_directory":
        (kit / "runtime/other").mkdir(mode=0o700)
    else:
        directory.rmdir()
        directory.symlink_to(kit / "secrets", target_is_directory=True)
    monkeypatch.setattr(subprocess, "Popen", fail)
    with pytest.raises((control.KitError, OSError)):
        control._compose(kit, {"config": {"deployment_id": "synthetic-install"}}, ["ps"])


def test_offline_checker_accepts_empty_safe_docker_state_without_subprocess(kit, monkeypatch):
    control._docker_config_directory(kit)
    forbid_offline_effects(monkeypatch)
    assert control.validate_bundle(kit, require_inputs=False)["configured"]


def test_real_cli_draft_and_configured_transferable_controller(tmp_path, repository, conf):
    reference = Path(os.environ.get("SHADAI_PRODUCTION_CLI_FIXTURE", Path(__file__).parents[1]))
    for relative in ("docker-compose.yml", "docker-compose.telemetry.yml", "config/shadai.yaml.example"):
        source = reference / relative
        if not source.is_file():
            pytest.skip("installed test image needs explicit public CLI fixture inputs")
        destination = repository / relative
        destination.parent.mkdir(exist_ok=True)
        destination.write_bytes(source.read_bytes())
    subprocess.run(["git", "-C", str(repository), "add", "docker-compose.yml", "docker-compose.telemetry.yml",
                    "config/shadai.yaml.example"], check=True)
    subprocess.run(["git", "-C", str(repository), "commit", "--quiet", "-m", "public compose fixture"], check=True)
    draft = tmp_path / "community-draft"
    command = [sys.executable, "-m", "shadai.deploy.production", "prepare", "--source-tree", str(repository)]
    prepared = subprocess.run([*command, "--output", str(draft)], capture_output=True, timeout=30)
    assert prepared.returncode == 0, prepared.stderr.decode()
    assert json.loads(prepared.stdout)["status"] == "configuration_required"
    checked = subprocess.run([sys.executable, str(draft / "control.py"), "check"], capture_output=True, timeout=30)
    assert checked.returncode == 2 and json.loads(checked.stdout)["status"] == "configuration_required"
    public = tmp_path / "reviewed-public.json"
    public.write_bytes(control.json_bytes(conf))
    public.chmod(0o600)
    configured = tmp_path / "configured-release"
    prepared = subprocess.run([*command, "--output", str(configured), "--config", str(public)],
                              capture_output=True, timeout=30)
    assert prepared.returncode == 0, prepared.stderr.decode()
    assert json.loads(prepared.stdout)["status"] == "prepared"
    seed_inputs(configured, "collectors")
    moved = tmp_path / "transferred release"
    configured.rename(moved)
    checked = subprocess.run([sys.executable, str(moved / "control.py"), "check", "--stage", "collectors"],
                             capture_output=True, timeout=30)
    assert checked.returncode == 0, checked.stdout.decode()
    assert json.loads(checked.stdout) == {"status": "offline_check_passed", "stage": "collectors"}
    assert b"SYNTHETIC_METADATA_ONLY" not in checked.stdout + checked.stderr + prepared.stdout + prepared.stderr


def test_owned_cli_state_cleanup_never_follows_links_or_other_trees(kit, tmp_path):
    state = control._docker_config_directory(kit)
    sibling = control._docker_config_directory(kit)
    external = tmp_path / "must-survive"
    external.write_text("DO_NOT_TOUCH")
    (state / "nested").mkdir(mode=0o700)
    (state / "nested/build-record").write_text("synthetic public metadata")
    (state / "nested/outside-link").symlink_to(external)
    control._remove_owned_cli_state(kit, state)
    assert not state.exists() and sibling.is_dir()
    assert external.read_text() == "DO_NOT_TOUCH"


@pytest.mark.parametrize("kind", ["hardlink", "fifo", "depth", "size"])
def test_owned_cli_cleanup_refuses_ambiguous_or_unbounded_state(kit, tmp_path, kind):
    state = control._docker_config_directory(kit)
    external = tmp_path / "must-survive"
    external.write_text("DO_NOT_TOUCH")
    if kind == "hardlink":
        os.link(external, state / "linked")
    elif kind == "fifo":
        os.mkfifo(state / "fifo", 0o600)
    elif kind == "size":
        with (state / "sparse").open("wb") as writer:
            writer.truncate(control.MAX_TOTAL_BYTES + 1)
    else:
        current = state
        for _index in range(18):
            current = current / "child"
            current.mkdir(mode=0o700)
    with pytest.raises(control.KitError, match="docker_state_cleanup_required"):
        control._remove_owned_cli_state(kit, state)
    assert state.is_dir() and external.read_text() == "DO_NOT_TOUCH"


def test_docker_client_timeout_reaps_own_group_and_keeps_other_process(kit, tmp_path, monkeypatch):
    manifest = control.validate_bundle(kit, require_inputs=False)
    original = subprocess.Popen
    child_record = tmp_path / "owned-child.pid"
    script = (
        "import subprocess,sys,time,signal; from pathlib import Path; "
        "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
        f"Path({str(child_record)!r}).write_text(str(child.pid)); "
        "signal.signal(signal.SIGTERM,lambda *_: (child.wait(timeout=1),sys.exit(0))); time.sleep(60)"
    )
    owned = []

    def popen(_command, **kwargs):
        process = original([sys.executable, "-c", script], **kwargs)
        owned.append(process)
        return process
    other = original([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    monkeypatch.setattr(subprocess, "Popen", popen)
    try:
        with pytest.raises(control.KitError, match="docker_command_timed_out"):
            control._compose(kit, manifest, ["ps"], timeout=0.4)
        assert owned[0].returncode is not None
        assert other.poll() is None
        assert not list((kit / "runtime/docker-config").iterdir())
        if child_record.is_file():
            child_status = Path("/proc") / child_record.read_text() / "status"
            assert not child_status.exists() or "\nState:\tZ" in child_status.read_text()
    finally:
        other.terminate()
        other.wait(timeout=5)


def test_docker_capture_and_cli_config_cleanup_after_success(kit, monkeypatch):
    manifest = control.validate_bundle(kit, require_inputs=False)
    original = subprocess.Popen

    def popen(_command, **kwargs):
        return original([sys.executable, "-c", "print('synthetic public status')"], **kwargs)
    monkeypatch.setattr(subprocess, "Popen", popen)
    assert control._compose(kit, manifest, ["ps"], capture=True) == b"synthetic public status\n"
    assert not list((kit / "runtime/docker-config").iterdir())


def test_source_replacement_refs_cannot_substitute_recorded_commit(repository):
    def git(*arguments):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repository), *arguments]).strip()

    original_revision = git("rev-parse", "HEAD").decode()
    original_tree = git("rev-parse", "HEAD^{tree}").decode()
    (repository / "public.txt").write_bytes(b"replacement source must never be attributed to original commit\n")
    git("add", "public.txt")
    git("commit", "--quiet", "-m", "synthetic replacement commit")
    replacement = git("rev-parse", "HEAD").decode()
    git("update-ref", "HEAD", original_revision)
    git("replace", original_revision, replacement)
    revision, tree, files = producer._snapshot(repository)
    assert revision == original_revision and tree == original_tree
    assert files["public.txt"] == b"public committed bytes\n"


def test_missing_promisor_blob_never_runs_local_fetch_helper(repository, tmp_path):
    blob = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD:public.txt"]).decode().strip()
    marker = tmp_path / "fetch-helper-invoked"
    helper = tmp_path / "synthetic-upload-pack"
    helper.write_text("#!/bin/sh\nprintf invoked > " + shlex.quote(str(marker)) + "\nexit 1\n")
    helper.chmod(0o700)
    for key, value in (("core.repositoryformatversion", "1"), ("extensions.partialClone", "origin"),
                       ("remote.origin.url", str(repository)), ("remote.origin.promisor", "true"),
                       ("remote.origin.partialCloneFilter", "blob:none"), ("protocol.file.allow", "always"),
                       ("remote.origin.uploadpack", str(helper))):
        subprocess.run(["git", "-C", str(repository), "config", key, value], check=True)
    (repository / ".git/objects" / blob[:2] / blob[2:]).unlink()
    # Positive fixture control: ordinary Git can try its configured local
    # promisor helper. The helper has no network access and only writes a marker.
    environment = {key: value for key, value in os.environ.items() if key != "GIT_NO_LAZY_FETCH"}
    ordinary = subprocess.run(["git", "-C", str(repository), "cat-file", "-p", blob],
                              env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    assert ordinary.returncode != 0 and marker.read_text() == "invoked"
    marker.unlink()
    with pytest.raises(control.KitError, match="git_failed"):
        producer._snapshot(repository)
    assert not marker.exists(), "offline source export invoked a promisor fetch helper"


@pytest.mark.parametrize("field,value", [("edge_subnet", 2887647232), ("edge_frontend_ip", 2887647234),
                                        ("edge_api_ip", 2887647235), ("edge_tls_ip", 2887647236)])
def test_edge_addresses_require_json_strings_before_source_or_output(tmp_path, conf, monkeypatch, field, value):
    configuration = tmp_path / "public-numeric-edge.json"
    configuration.write_bytes(control.json_bytes({**conf, field: value}))
    configuration.chmod(0o600)
    output = tmp_path / "must-not-be-created"
    monkeypatch.setattr(producer, "_snapshot", fail)
    with pytest.raises(control.KitError, match="^invalid_configuration$"):
        producer.prepare(tmp_path / "unused-source", output, configuration)
    assert not output.exists()
