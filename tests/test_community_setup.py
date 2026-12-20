"""Synthetic offline community wizard acceptance; no tenant or credential input."""
from __future__ import annotations

import copy
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from shadai.deploy import community
from shadai.deploy import production_control as control

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux production kit and dirfd proof")
FRESH = ["fresh", "", "console.example.org", "zscaler.example.org", "https://tenant.example.org", "no", "yes"]


class Terminal(io.StringIO):
    def isatty(self):
        return True


def answers(lines):
    return Terminal("\n".join(lines) + "\n")


def fail(*_args, **_kwargs):
    raise AssertionError("Forbidden side effect")


def reference_root():
    return Path(os.environ.get("SHADAI_COMMUNITY_TEST_ROOT", Path(__file__).parents[1]))


@pytest.fixture
def repository(tmp_path):
    path = tmp_path / "synthetic-repo"
    path.mkdir(mode=0o700)
    source = reference_root()
    for relative in ("docker-compose.yml", "docker-compose.telemetry.yml", "config/shadai.yaml.example"):
        target = path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((source / relative).read_bytes())
    (path / "catalog/builtin").mkdir(parents=True)
    (path / "catalog/builtin/synthetic.yaml").write_text(
        "id: synthetic-ai\ncanonical_name: Synthetic AI\ncategory: chatbot\nsignatures: {}\n")
    (path / ".gitignore").write_text("secrets/\n.env\n")
    for args in (["init", "--quiet"], ["config", "user.name", "Synthetic Community Test"],
                 ["config", "user.email", "synthetic@example.invalid"], ["add", "."],
                 ["commit", "--quiet", "-m", "synthetic public source"]):
        subprocess.run(["git", "-C", str(path), *args], check=True, stdout=subprocess.DEVNULL)
    (path / "secrets").mkdir(mode=0o700)
    (path / "secrets/operator-key.txt").write_text("CANARY_PRIVATE_NEVER_READ")
    (path / ".env").write_text("CANARY_PRIVATE_NEVER_READ")
    return path


@pytest.fixture
def existing_conf():
    return {**copy.deepcopy(control.DRAFT_CONFIG), "deployment_id": "retained-project",
            "public_host": "console.example.org", "zscaler_host": "zscaler.example.org",
            "netskope_origin": "https://tenant.example.org", "netskope_start_epoch": 1700000000,
            "tenant_id": "11111111-2222-4333-8444-555555555555", "netskope_collector_id": "existing-netskope",
            "netskope_site_id": "retained-site", "zscaler_collector_id": "existing-zscaler",
            "zscaler_feed_id": "retained-feed", "edge_subnet": "172.29.2.0/24",
            "edge_frontend_ip": "172.29.2.2", "edge_api_ip": "172.29.2.3", "edge_tls_ip": "172.29.2.4",
            "use_core_ca": True, "use_netskope_ca": True,
            "declared_applications": [{"parser_version": "netskope-application-v1", "source_type": "casb",
                                       "reported_name": "Synthetic Public Report", "catalog_item_id": "synthetic-ai"}]}


def write_conf(tmp_path, value):
    path = tmp_path / "existing-public.json"
    path.write_bytes(control.json_bytes(value))
    path.chmod(0o600)
    return path


def offline_guard(monkeypatch):
    monkeypatch.setattr(socket, "socket", fail)
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(socket, "create_connection", fail)
    original_popen, original_open = subprocess.Popen, os.open

    def popen(command, *args, **kwargs):
        assert Path(command[0]).name == "git"
        assert "--no-lazy-fetch" in command and "--no-replace-objects" in command
        return original_popen(command, *args, **kwargs)

    def opened(path, flags, *args, **kwargs):
        if not flags & os.O_DIRECTORY:
            assert str(path) not in {"operator-key.txt", ".env"}
        return original_open(path, flags, *args, **kwargs)
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(subprocess, "run", fail)
    monkeypatch.setattr(os, "open", opened)


@pytest.mark.parametrize("lang,mode,yes,no", [("en", "fresh", "yes", "no"), ("fr", "nouvelle", "oui", "non")])
def test_fresh_answers_create_configured_sealed_offline_kit(repository, tmp_path, monkeypatch, lang, mode, yes, no):
    output = tmp_path / "fresh kit"
    transcript = io.StringIO()
    known_uuid = uuid.UUID("11111111-2222-4333-8444-555555555555")
    monkeypatch.setattr(community.uuid, "uuid4", lambda: known_uuid)
    monkeypatch.setattr(community.time, "time", lambda: 1800000000)
    offline_guard(monkeypatch)
    lines = [mode, "", "console.example.org", "zscaler.example.org", "https://tenant.example.org", no, yes]
    manifest = community.run_setup(repository, output, lang=lang, source=answers(lines), destination=transcript)
    assert manifest["configured"] is True
    assert manifest["config"]["tenant_id"] == str(known_uuid)
    assert manifest["config"]["netskope_start_epoch"] == 1800000000
    assert stat.S_IMODE(output.stat().st_mode) == 0o700
    assert not list(tmp_path.glob(".shadai-community-*"))
    assert not (output / "source/secrets").exists() and not (output / "source/.env").exists()
    assert control.validate_bundle(output, require_inputs=False)["config"] == manifest["config"]
    with pytest.raises(FileNotFoundError):
        control.validate_bundle(output, stage="collectors")
    text = transcript.getvalue()
    assert "CANARY_PRIVATE" not in text and "core-start --legacy-writers-stopped" in text
    assert community.GUIDE_URL in text


@pytest.mark.parametrize("advanced", [False, True])
def test_from_config_preserves_exact_uuid_and_all_advanced_fields(
        repository, tmp_path, existing_conf, advanced, monkeypatch):
    provided = write_conf(tmp_path, existing_conf)
    offline_guard(monkeypatch)
    lines = ["existing", "", "", "", "", "yes" if advanced else "no"]
    if advanced:
        lines += [""] * 11
    lines += ["yes"]
    output = tmp_path / "retained-kit"
    manifest = community.run_setup(repository, output, from_config=provided, source=answers(lines),
                                   destination=io.StringIO())
    assert manifest["config"] == control.validate_config(existing_conf)
    assert json.loads((output / "config/declared-applications.json").read_bytes())["applications"] == (
        existing_conf["declared_applications"])
    assert provided.read_bytes() == control.json_bytes(existing_conf)


def test_existing_install_without_file_requires_explicit_uuid_and_window(repository, tmp_path, existing_conf):
    lines = ["existing", existing_conf["tenant_id"], "retained-project", "console.example.org", "zscaler.example.org",
             "https://tenant.example.org", "1700000000", "no", "yes"]
    manifest = community.run_setup(repository, tmp_path / "existing-kit", source=answers(lines),
                                   destination=io.StringIO())
    assert manifest["config"]["tenant_id"] == existing_conf["tenant_id"]
    assert manifest["config"]["netskope_start_epoch"] == 1700000000


def test_advanced_edit_uses_existing_canonical_validator(tmp_path):
    lines = ["fresh", "", "console.example.org", "zscaler.example.org", "https://tenant.example.org", "yes",
             "netskope-id", "site-id", "zscaler-id", "feed-id", "1700000000", "10.20.30.0/24", "10.20.30.2",
             "10.20.30.3", "10.20.30.4", "yes", "no"]
    config = community.collect_configuration(community.Prompts(answers(lines), io.StringIO(), "en"))
    assert config["netskope_collector_id"] == "netskope-id" and config["edge_tls_ip"] == "10.20.30.4"
    assert config["use_core_ca"] is True and config["use_netskope_ca"] is False


@pytest.mark.parametrize("prefix", range(7))
def test_eof_at_any_prompt_never_creates_output_or_temp(tmp_path, monkeypatch, prefix):
    monkeypatch.setattr(community, "_preflight_dependencies", lambda *_args: None)
    monkeypatch.setattr(community.production, "prepare", fail)
    stream = Terminal("\n".join(FRESH[:prefix]) + ("\n" if prefix else ""))
    with pytest.raises(control.KitError, match="cancelled"):
        community.run_setup(tmp_path, tmp_path / "absent", source=stream, destination=io.StringIO())
    assert not (tmp_path / "absent").exists() and not list(tmp_path.glob(".shadai-community-*"))


@pytest.mark.parametrize("change,code", [
    ({0: ""}, "invalid_input"), ({0: "unknown"}, "invalid_input"), ({2: "CANARY.invalid"}, "invalid_configuration"),
    ({2: "CANARY\x1b[31m"}, "invalid_input"), ({2: "a" * 1025}, "input_too_long"),
    ({2: "é" * 600}, "input_too_long"), ({6: "no"}, "cancelled"), ({6: ""}, "cancelled"),
    ({6: "cancel"}, "cancelled"), ({5: "maybe"}, "invalid_input"),
])
def test_invalid_oversize_and_cancelled_answers_never_echo_or_write(tmp_path, monkeypatch, change, code):
    monkeypatch.setattr(community, "_preflight_dependencies", lambda *_args: None)
    monkeypatch.setattr(community.production, "prepare", fail)
    lines = FRESH.copy()
    for index, value in change.items():
        lines[index] = value
    transcript = io.StringIO()
    with pytest.raises(control.KitError, match=code):
        community.run_setup(tmp_path, tmp_path / "absent", source=answers(lines), destination=transcript)
    assert "CANARY" not in transcript.getvalue()
    assert not (tmp_path / "absent").exists() and not list(tmp_path.glob(".shadai-community-*"))


def test_ctrl_c_is_clean_fixed_exit_and_zero_output_files(tmp_path, monkeypatch, capsys):
    class Interrupted(Terminal):
        def readline(self, *_args):
            raise KeyboardInterrupt()
    monkeypatch.setattr(community, "_preflight_dependencies", lambda *_args: None)
    monkeypatch.setattr(sys, "stdin", Interrupted())
    assert community.main(["--output", str(tmp_path / "absent")]) == 2
    assert '{"status": "cancelled"}' in capsys.readouterr().out
    assert not (tmp_path / "absent").exists() and not list(tmp_path.glob(".shadai-community-*"))


def test_noninteractive_terminal_fails_without_reading_or_importing_dependencies(tmp_path, monkeypatch):
    monkeypatch.setattr(community, "_preflight_dependencies", fail)
    with pytest.raises(control.KitError, match="interactive_terminal_required"):
        community.run_setup(tmp_path, tmp_path / "absent", source=io.StringIO("fresh\n"), destination=io.StringIO())
    assert list(tmp_path.iterdir()) == []


def test_missing_yaml_preflight_has_no_questions_or_files(tmp_path, monkeypatch, capsys):
    class NoQuestions(Terminal):
        readline = fail
    def missing(_name):
        raise ImportError("CANARY_IMPORT_DETAIL")
    monkeypatch.setattr(community.importlib, "import_module", missing)
    monkeypatch.setattr(sys, "stdin", NoQuestions())
    assert community.main(["--output", str(tmp_path / "absent")]) == 2
    text = capsys.readouterr().out
    assert '{"status": "dependency_required"}' in text and "requirements/community.lock" in text
    assert "pip install --require-hashes --no-deps --only-binary=:all: -r requirements/community.lock" in text
    assert "CANARY" not in text and "Installation:" not in text
    assert list(tmp_path.iterdir()) == []


def test_mapping_dependency_preflight_refuses_without_dropping_config(tmp_path, existing_conf, monkeypatch):
    provided = write_conf(tmp_path, existing_conf)
    original = community.importlib.import_module
    def missing(name):
        if name == "shadai.engine.catalog_loader":
            raise ImportError("CANARY_IMPORT_DETAIL")
        return original(name)
    monkeypatch.setattr(community.importlib, "import_module", missing)
    transcript = io.StringIO()
    with pytest.raises(control.KitError, match="backend_dependencies_required"):
        community.run_setup(tmp_path, tmp_path / "absent", from_config=provided, source=Terminal(),
                            destination=transcript)
    assert transcript.getvalue() == "" and not (tmp_path / "absent").exists()
    assert provided.read_bytes() == control.json_bytes(existing_conf)


def test_from_config_cannot_rotate_uuid_by_selecting_fresh(tmp_path, existing_conf, monkeypatch):
    provided = write_conf(tmp_path, existing_conf)
    monkeypatch.setattr(community, "_preflight_dependencies", lambda *_args: None)
    with pytest.raises(control.KitError, match="configuration_mode_conflict"):
        community.run_setup(tmp_path, tmp_path / "absent", from_config=provided, source=answers(["fresh"]),
                            destination=io.StringIO())
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize("kind", ["directory", "symlink", "hardlink", "unsafe_parent"])
def test_existing_or_unsafe_destination_refused_unchanged(tmp_path, monkeypatch, kind):
    monkeypatch.setattr(community, "_preflight_dependencies", lambda *_args: None)
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("DO_NOT_TOUCH")
    target = tmp_path / "output"
    if kind == "directory":
        target.mkdir()
    elif kind == "symlink":
        target.symlink_to(sentinel)
    elif kind == "hardlink":
        os.link(sentinel, target)
    else:
        parent = tmp_path / "unsafe"
        parent.mkdir(mode=0o777)
        parent.chmod(0o777)
        target = parent / "output"
    with pytest.raises(control.KitError):
        community.run_setup(tmp_path, target, source=Terminal(), destination=io.StringIO())
    assert sentinel.read_text() == "DO_NOT_TOUCH" and not list(tmp_path.glob(".shadai-community-*"))


def test_private_temporary_config_cleanup_and_honest_partial_destination(tmp_path, monkeypatch):
    monkeypatch.setattr(community, "_preflight_dependencies", lambda *_args: None)
    target = tmp_path / "partial"
    def partial(_source, output, config):
        assert stat.S_IMODE(config.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(config.stat().st_mode) == 0o600
        assert control.validate_config(json.loads(config.read_bytes()))
        output.mkdir(mode=0o700)
        (output / "partial-public.txt").write_text("inspect this partial output")
        raise control.KitError("synthetic_preparation_failure")
    monkeypatch.setattr(community.production, "prepare", partial)
    with pytest.raises(control.KitError, match="synthetic_preparation_failure"):
        community.run_setup(tmp_path, target, source=answers(FRESH), destination=io.StringIO())
    assert (target / "partial-public.txt").read_text() == "inspect this partial output"
    assert not list(tmp_path.glob(".shadai-community-*"))


def test_lock_is_exact_existing_pyyaml_stanza():
    root = reference_root()
    runtime = (root / "requirements/runtime.txt").read_text()
    stanza = re.search(r"(?m)^pyyaml==[^\n]+\n(?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+", runtime)
    assert stanza is not None
    community_lock = (root / "requirements/community.lock").read_text()
    assert community_lock.split("\n", 1)[1] == stanza.group(0)


def test_repo_entry_help_and_installed_module_help_need_only_stdlib():
    root = reference_root()
    commands = [[sys.executable, "-S", str(root / "scripts/community-setup.py"), "--help"],
                [sys.executable, "-S", "-m", "shadai.deploy.community", "--help"]]
    environment = {**os.environ, "PYTHONPATH": str(Path(community.__file__).parents[2])}
    for command in commands:
        selected_environment = environment if "-m" in command else {**environment, "PYTHONPATH": ""}
        result = subprocess.run(command, env=selected_environment, capture_output=True, timeout=10)
        assert result.returncode == 0, result.stderr.decode()
        assert b"--from-config" in result.stdout and b"--lang" in result.stdout


@pytest.mark.parametrize("raw", [b'{"version":1,"version":1}', b'{"unexpected":"CANARY"}',
                                b'{"value":NaN}', b" " * 65537],
                         ids=["duplicate", "unknown", "nonfinite", "oversize"])
def test_from_config_strict_bounded_public_json_before_questions(tmp_path, monkeypatch, raw):
    monkeypatch.setattr(community, "_preflight_dependencies", lambda *_args: None)
    provided = tmp_path / "bad-public.json"
    provided.write_bytes(raw)
    provided.chmod(0o600)
    transcript = io.StringIO()
    with pytest.raises(control.KitError):
        community.run_setup(tmp_path, tmp_path / "absent", from_config=provided, source=Terminal(),
                            destination=transcript)
    assert transcript.getvalue() == "" and not (tmp_path / "absent").exists()


def test_public_line_boundaries_and_controls_are_fixed_errors():
    prompts = community.Prompts(Terminal("a" * 1024 + "\r\n"), io.StringIO(), "en")
    assert prompts.line("Synthetic public field") == "a" * 1024
    prompts = community.Prompts(Terminal("\ud800\n"), io.StringIO(), "en")
    with pytest.raises(control.KitError, match="invalid_input"):
        prompts.line("Synthetic public field")


@pytest.mark.parametrize("stage", ["core", "collectors"])
def test_generated_standalone_controller_refuses_missing_keys(repository, tmp_path, stage):
    output = tmp_path / "configured-without-keys"
    community.run_setup(repository, output, source=answers(FRESH), destination=io.StringIO())
    result = subprocess.run([sys.executable, str(output / "control.py"), "check", "--stage", stage],
                            capture_output=True, timeout=10)
    assert result.returncode == 2
    assert json.loads(result.stdout) == {"status": "operation_failed"}
    assert b"CANARY_PRIVATE" not in result.stdout + result.stderr


@pytest.mark.parametrize("entry", ["repo", "module"])
def test_actual_interactive_entry_prepares_from_own_synthetic_commit(repository, tmp_path, entry):
    import pty

    target = tmp_path / (entry + "-entry-kit")
    command = [sys.executable, str(reference_root() / "scripts/community-setup.py")] if entry == "repo" else (
        [sys.executable, "-m", "shadai.deploy.community"])
    command += ["--output", str(target), "--source-tree", str(repository)]
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(command, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        os.close(slave)
        slave = None
        os.write(master, ("\n".join(FRESH) + "\n").encode())
        try:
            stdout, stderr = process.communicate(timeout=30)
        except BaseException:
            process.kill()
            process.wait(timeout=5)
            raise
        assert process.returncode == 0, stdout.decode() + stderr.decode()
        manifest = control.validate_bundle(target, require_inputs=False)
        revision = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD"]).decode().strip()
        assert manifest["source_revision"] == revision
        assert not (target / "source/src/shadai/deploy/community.py").exists()
        assert b"CANARY_PRIVATE" not in stdout + stderr
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)


@pytest.mark.parametrize("kind", ["extra_leaf", "replaced_leaf"])
def test_temporary_cleanup_refuses_ambiguous_metadata_without_broad_deletion(tmp_path, kind):
    sentinel = tmp_path / "must-survive"
    sentinel.write_text("DO_NOT_TOUCH")
    with pytest.raises(control.KitError, match="temporary_cleanup_required"):
        with community._temporary_configuration(tmp_path / "new-output", b"{}") as temporary:
            if kind == "extra_leaf":
                (temporary.parent / "extra.txt").write_text("leave for review")
            else:
                temporary.unlink()
                temporary.symlink_to(sentinel)
    assert sentinel.read_text() == "DO_NOT_TOUCH"
    assert len(list(tmp_path.glob(".shadai-community-*"))) == 1


def test_ctrl_c_after_confirm_retains_partial_destination_and_reports_it(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(community, "_preflight_dependencies", lambda *_args: None)
    monkeypatch.setattr(sys, "stdin", answers(FRESH))
    target = tmp_path / "interrupted"
    def interrupted(_source, output, _config):
        output.mkdir(mode=0o700)
        (output / "partial.txt").write_text("keep this public partial result")
        raise KeyboardInterrupt()
    monkeypatch.setattr(community.production, "prepare", interrupted)
    assert community.main(["--output", str(target), "--source-tree", str(tmp_path)]) == 2
    transcript = capsys.readouterr().out
    assert '{"status": "cancelled"}' in transcript and community.TEXT["en"]["partial"] in transcript
    assert (target / "partial.txt").exists() and not list(tmp_path.glob(".shadai-community-*"))
