"""Offline installer contracts. Commands, downloads and Docker are fixture-only."""
import hashlib
import importlib.util
import json
import os
import shlex
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/install-community.py"
POSIX = pytest.mark.skipif(sys.platform != "linux", reason="Linux directory/process contracts")
CID = "a" * 64
NID = "b" * 64
INSTALLATION = "c" * 32


@pytest.fixture
def installer():
    spec = importlib.util.spec_from_file_location("community_installer", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def root(installer, tmp_path):
    if sys.platform != "linux":
        pytest.skip("Linux directory descriptors")
    target = installer.Root(tmp_path / "installation")
    try:
        yield target
    finally:
        target.close()


def forbidden(*args, **kwargs):
    raise AssertionError("external or persistent operation forbidden")


@pytest.mark.parametrize("arguments", [[], ["--help"], ["demo", "--help"], ["prepare-production", "--help"]])
def test_help_is_in_memory_and_has_no_side_effects(installer, monkeypatch, capsys, arguments):
    namespace = {"__name__": "memory_only"}
    exec(compile(SCRIPT.read_bytes(), "<verified-community-launcher>", "exec"), namespace)
    monkeypatch.setattr(namespace["subprocess"], "Popen", forbidden)
    namespace["preflight"] = forbidden
    namespace["download"] = forbidden
    try:
        result = namespace["main"](arguments)
    except SystemExit as exc:
        result = exc.code
    assert result == 0
    assert "prepare-production" in capsys.readouterr().out


@pytest.mark.parametrize("arguments", [["upgrade"], ["demo", "--from-config", "anything"],
                                      ["demo", "--lang", "de"], ["demo", "--url", "https://bad.invalid"],
                                      ["demo", "--directory"], ["prepare-production", "--resume"]])
def test_invalid_arguments_never_preflight(installer, monkeypatch, arguments):
    monkeypatch.setattr(installer, "preflight", forbidden)
    with pytest.raises(SystemExit) as caught:
        installer.main(arguments)
    assert caught.value.code == 2


@pytest.mark.parametrize("error,expected", [("git_required", 2), ("interactive_terminal_required", 2),
                                         ("demo_resources_exist", 2), ("cancel", 130)])
def test_preflight_failure_creates_no_output(installer, tmp_path, monkeypatch, capsys, error, expected):
    target = tmp_path / "absent"
    def reject(*args):
        if error == "cancel":
            raise KeyboardInterrupt
        raise installer.InstallError(error)
    monkeypatch.setattr(installer, "preflight", reject)
    monkeypatch.setattr(installer, "Root", forbidden)
    monkeypatch.setattr(installer, "download", forbidden)
    assert installer.main(["demo", "--directory", str(target)]) == expected
    assert not target.exists()
    assert capsys.readouterr().err.strip() == "status=" + ("cancelled" if error == "cancel" else error)


@pytest.mark.parametrize("defect,status", [("platform", "linux_amd64_or_arm64_required"),
                                         ("arch", "linux_amd64_or_arm64_required"),
                                         ("python", "python_312_required"), ("root", "nonroot_required")])
def test_common_prerequisites_precede_directory_or_commands(installer, tmp_path, monkeypatch, defect, status):
    monkeypatch.setattr(installer.sys, "platform", "win32" if defect == "platform" else "linux")
    monkeypatch.setattr(installer.platform, "machine", lambda: "s390x" if defect == "arch" else "aarch64")
    monkeypatch.setattr(installer.sys, "version_info", (3, 11) if defect == "python" else (3, 12))
    monkeypatch.setattr(installer.os, "geteuid", lambda: 0 if defect == "root" else 10001, raising=False)
    monkeypatch.setattr(installer, "open_parent", forbidden)
    monkeypatch.setattr(installer, "run", forbidden)
    with pytest.raises(installer.InstallError, match=status):
        installer.preflight(SimpleNamespace(mode="demo"), tmp_path / "absent", INSTALLATION)


@POSIX
@pytest.mark.parametrize("kind", ["existing", "symlink", "unsafe", "missing", "relative"])
def test_destination_refuses_unsafe_or_existing_paths(installer, tmp_path, kind):
    parent = tmp_path / "parent"
    parent.mkdir(mode=0o700)
    target = parent / "new"
    if kind == "existing":
        target.mkdir()
        (target / "sentinel").write_text("retained")
    elif kind == "symlink":
        (tmp_path / "link").symlink_to(parent, target_is_directory=True)
        target = tmp_path / "link/new"
    elif kind == "unsafe":
        parent.chmod(0o777)
    elif kind == "missing":
        target = parent / "absent/new"
    else:
        target = Path("relative")
    with pytest.raises((installer.InstallError, OSError)):
        installer.Root(target)
    if kind == "existing":
        assert (target / "sentinel").read_text() == "retained"
    elif kind != "relative":
        assert not target.exists()


@pytest.mark.parametrize("effective_uid,owner,allowed", [(1001, 1001, True), (1001, 0, True),
                                                     (1001, 10001, False), (10001, 10001, True),
                                                     (10001, 0, True), (10001, 1001, False)])
def test_parent_directory_ownership_tracks_effective_uid(installer, monkeypatch, effective_uid, owner, allowed):
    info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=owner)
    monkeypatch.setattr(installer.os, "geteuid", lambda: effective_uid, raising=False)
    if allowed:
        installer.directory_info(info)
    else:
        with pytest.raises(installer.InstallError, match="unsafe_directory"):
            installer.directory_info(info)


def test_root_exclusive_writes_and_identity_recheck(root, installer):
    assert stat.S_IMODE(root.path.stat().st_mode) == 0o700
    root.write("sentinel", b"first")
    assert stat.S_IMODE((root.path / "sentinel").stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        root.write("sentinel", b"second")
    original = root.path.with_name("retained")
    root.path.rename(original)
    root.path.mkdir(mode=0o700)
    with pytest.raises(installer.InstallError, match="identity_changed"):
        root.check()
    assert (original / "sentinel").read_bytes() == b"first"
    assert not list(root.path.iterdir())


def test_git_and_docker_environments_ignore_hostile_inheritance(installer, tmp_path, monkeypatch):
    hostile = {"DOCKER_HOST": "tcp://bad.invalid", "DOCKER_CONTEXT": "production", "DOCKER_CONFIG": "/secret",
               "COMPOSE_FILE": "bad.yaml", "COMPOSE_PROFILES": "production", "HTTP_PROXY": "http://secret",
               "LD_PRELOAD": "/secret", "PYTHONPATH": "/secret", "GIT_CONFIG_COUNT": "1",
               "GIT_SSL_NO_VERIFY": "true", "SSH_AUTH_SOCK": "/secret", "PIP_EXTRA_INDEX_URL": "https://bad.invalid"}
    for key, value in hostile.items():
        monkeypatch.setenv(key, value)
    docker = installer.Docker("/usr/bin/docker", tmp_path, "demo-project")
    assert set(docker.env) == {"PATH", "LANG", "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "COMPOSE_DISABLE_ENV_FILE"}
    env = installer.git_environment(tmp_path)
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_ALLOW_PROTOCOL"] == "https"
    assert env["GIT_SSL_NO_VERIFY"] == "false"
    assert not set(hostile).intersection(docker.env)
    assert "GIT_CONFIG_COUNT" not in env and "SSH_AUTH_SOCK" not in env
    command = installer.git_command("/usr/bin/git")
    for option in ("credential.helper=", "core.hooksPath=/dev/null", "http.sslVerify=true",
                   "http.followRedirects=false", "protocol.allow=never", "protocol.https.allow=always"):
        assert option in command


@POSIX
def test_production_no_tty_fails_before_git_or_destination(installer, tmp_path, monkeypatch):
    actual_uid = os.geteuid()
    if actual_uid == 0:
        pytest.skip("Production preflight requires a nonroot host")
    assert tmp_path.stat().st_uid == actual_uid
    import builtins
    real_open = builtins.open
    def no_tty(path, *args, **kwargs):
        if path == "/dev/tty":
            raise OSError("no controlling terminal")
        return real_open(path, *args, **kwargs)
    monkeypatch.setattr(builtins, "open", no_tty)
    monkeypatch.setattr(installer, "executable", forbidden)
    monkeypatch.setattr(installer, "download", forbidden)
    with pytest.raises(installer.InstallError, match="interactive_terminal_required"):
        installer.preflight(SimpleNamespace(mode="prepare-production"), tmp_path / "new", INSTALLATION)
    assert not (tmp_path / "new").exists()


def checkout_fixture(installer, root):
    checkout = root.mkdir("fixture-checkout")
    (checkout / "file").write_text("public")
    return checkout


@pytest.mark.parametrize("defect,status", [("revision", "checkout_revision_mismatch"),
                                        ("tree", "checkout_tree_mismatch"), ("dirty", "checkout_not_clean"),
                                        ("ignored", "checkout_not_clean"), ("symlink", "unsafe_checkout_entry"),
                                        ("mode", "unsafe_checkout_entry")])
def test_checkout_rejects_mismatches_and_injections(root, installer, monkeypatch, defect, status):
    checkout = checkout_fixture(installer, root)
    if defect == "symlink":
        (checkout / "file").unlink()
        (checkout / "file").symlink_to("/etc/passwd")
    def query(command, **kwargs):
        if command[-2:] == ["rev-parse", "HEAD"]:
            return ("0" * 40 if defect == "revision" else installer.APP_REVISION).encode()
        if command[-2:] == ["rev-parse", "HEAD^{tree}"]:
            return ("0" * 40 if defect == "tree" else installer.APP_TREE).encode()
        if "status" in command:
            return b"?? injected\n" if defect == "dirty" else b"!! ignored\n" if defect == "ignored" else b""
        return (b"120000" if defect == "mode" else b"100644") + b" blob 123\tfile\0"
    monkeypatch.setattr(installer, "run", query)
    with pytest.raises(installer.InstallError, match=status):
        installer.verify_checkout(root, "/usr/bin/git", checkout, installer.git_environment(root.path))


@pytest.mark.parametrize("failure", [None, "git_fetch_failed", "dependencies_failed", "wizard_failed"])
def test_production_commands_are_pinned_and_never_activate(root, installer, monkeypatch, failure):
    calls = []
    tty = object()
    verified = []
    monkeypatch.setattr(installer, "verify_checkout", lambda *a: verified.append(a))
    monkeypatch.setattr(installer, "validate_manifest", lambda path, **kw: {"configured": kw["configured"]})
    monkeypatch.setattr(installer, "Docker", forbidden)
    def command(arguments, **kwargs):
        calls.append((arguments, kwargs))
        if kwargs.get("status") == failure and failure is not None:
            raise installer.InstallError(failure)
        if kwargs.get("status") == "wizard_failed":
            (root.path / "production").mkdir(mode=0o700)
        return b""
    monkeypatch.setattr(installer, "run", command)
    if failure:
        with pytest.raises(installer.InstallError, match=failure):
            installer.prepare_production(root, "/usr/bin/git", tty, "fr")
    else:
        assert installer.prepare_production(root, "/usr/bin/git", tty, "fr") == root.path / "production"
    assert "fetch" in calls[1][0]
    assert calls[1][0][-2:] == [installer.REPOSITORY, installer.APP_REVISION]
    assert not any("docker" in " ".join(args).lower() or "activate" in args for args, _ in calls)
    pip = next(((args, opts) for args, opts in calls if opts.get("status") == "dependencies_failed"), None)
    wizard = next(((args, opts) for args, opts in calls if opts.get("status") == "wizard_failed"), None)
    if pip:
        args, opts = pip
        for flag in ("--isolated", "--require-hashes", "--no-deps", "--only-binary=:all:", "--no-cache-dir"):
            assert flag in args
        assert args[args.index("--index-url") + 1] == "https://pypi.org/simple"
        assert opts["env"]["PIP_CONFIG_FILE"] == os.devnull
    if failure in ("git_fetch_failed", "dependencies_failed"):
        assert wizard is None
        assert not (root.path / "production").exists()
    if wizard:
        args, opts = wizard
        assert opts["tty"] is tty
        assert args[1:3] == ["-I", "-B"]
        assert args[-2:] == ["--lang", "fr"]
        assert len(verified) == 2


def test_docker_cli_is_explicit_and_never_uses_shell(installer, tmp_path, monkeypatch):
    captured = []
    monkeypatch.setattr(installer, "run", lambda command, **kwargs: captured.append((command, kwargs)) or b"ok")
    docker = installer.Docker("/usr/bin/docker", tmp_path, "project")
    assert docker.call("compose", "version") == b"ok"
    command, options = captured[0]
    assert command == ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "--config", str(tmp_path),
                       "compose", "version"]
    assert options["env"]["HOME"] == str(tmp_path)
    assert options["cwd"] == tmp_path


@pytest.mark.parametrize("resource", ["container", "network", "volume"])
@pytest.mark.parametrize("project_kind", ["legacy", "unique"])
@pytest.mark.parametrize("criterion", ["name", "label"])
def test_legacy_and_unique_resources_block_without_mutation(installer, tmp_path, monkeypatch,
                                                          resource, project_kind, criterion):
    project = installer.LEGACY_PROJECT + "-" + INSTALLATION
    target = installer.LEGACY_PROJECT if project_kind == "legacy" else project
    docker = installer.Docker("docker", tmp_path, project)
    seen = []
    def identify(kind, *filters):
        seen.append((kind, filters))
        matches = any(f.startswith(criterion + "=") and f.endswith(target) for f in filters)
        return [CID] if kind == resource and matches else []
    monkeypatch.setattr(docker, "identifiers", identify)
    monkeypatch.setattr(docker, "call", forbidden)
    with pytest.raises(installer.InstallError, match="demo_resources_exist"):
        docker.refuse_existing()
    assert seen


@pytest.mark.parametrize("defect", ["shortid", "wrongid", "ownership", "project", None])
def test_cleanup_rechecks_full_identity_and_ownership(installer, tmp_path, monkeypatch, defect):
    project = "project"
    docker = installer.Docker("docker", tmp_path, project)
    removed = []
    def identify(kind, *filters):
        return ["a" * 12 if defect == "shortid" else CID] if kind == "container" else [NID]
    def call(*args, **kwargs):
        if "inspect" in args:
            kind, _, identifier = args
            labels = {installer.LABEL: "wrong" if defect == "ownership" else INSTALLATION,
                      "com.docker.compose.project": "wrong" if defect == "project" else project}
            return json.dumps([{"Id": "d" * 64 if defect == "wrongid" else identifier,
                                "Config": {"Labels": labels}, "Labels": labels}]).encode()
        removed.append(args)
        return b""
    monkeypatch.setattr(docker, "identifiers", identify)
    monkeypatch.setattr(docker, "call", call)
    report = docker.cleanup(INSTALLATION)
    if defect:
        assert report["required"] is True
        assert report["errors"]
        assert removed == ([("network", "rm", NID)] if defect == "shortid" else [])
    else:
        assert report["required"] is False
        assert removed == [("container", "rm", "--force", CID), ("network", "rm", NID)]


@pytest.mark.parametrize("failure", [None, "port", "up", "ownership", "http", "cancel", "cleanup", "receipt"])
def test_demo_receipt_and_primary_failure_owned_cleanup(root, installer, monkeypatch, capsys, failure):
    events = []
    reference = root.mkdir("fixture-reference")
    (reference / "source").mkdir()
    class FakeDocker:
        def __init__(self, path, config, project):
            self.project = project
        def refuse_existing(self):
            events.append("refuse")
        def call(self, *args, **kwargs):
            events.append(args)
            if "up" in args:
                if failure == "cancel":
                    raise KeyboardInterrupt
                if failure in ("up", "cleanup"):
                    raise installer.InstallError("primary_up_failed")
            return b""
        def identifiers(self, kind, *filters):
            return [CID] if kind == "container" else [NID]
        def owned(self, kind, identifier, installation):
            if failure == "ownership":
                raise installer.InstallError("docker_ownership_mismatch")
            return {"NetworkSettings": {"Ports": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}},
                    "State": {"Health": {"Status": "healthy"}}}
        def cleanup(self, installation, **kwargs):
            events.append("cleanup")
            if failure == "receipt":
                assert kwargs == {"known_containers": (CID,), "known_networks": [NID]}
            report = installer.cleanup_report()
            if failure == "cleanup":
                report["required"] = True
                report["errors"] = [{"operation": "remove_container", "status": "removal_failed"}]
            return report
    monkeypatch.setattr(installer, "Docker", FakeDocker)
    monkeypatch.setattr(installer, "validate_manifest", lambda *args, **kwargs: None)
    def port():
        if failure == "port":
            raise installer.InstallError("demo_port_busy")
    def http():
        if failure == "http":
            raise installer.InstallError("demo_http_verification_failed")
    monkeypatch.setattr(installer, "port_available", port)
    monkeypatch.setattr(installer, "check_demo_http", http)
    if failure == "receipt":
        def receipt_fails(*args):
            raise OSError("fixture receipt cannot be published")
        monkeypatch.setattr(installer, "publish_receipt", receipt_fails)
    if failure:
        expected = KeyboardInterrupt if failure == "cancel" else installer.InstallError
        with pytest.raises(expected) as caught:
            installer.start_demo(root, reference, "docker", INSTALLATION)
        assert "cleanup" in events
        if failure == "cleanup":
            assert str(caught.value) == "primary_up_failed"
        if failure == "receipt":
            assert str(caught.value) == "receipt_failed"
    else:
        assert installer.start_demo(root, reference, "docker", INSTALLATION) == (CID, [NID])
        assert "cleanup" not in events
    if failure == "receipt":
        assert not (root.path / "receipt.json").exists()
        transcript = capsys.readouterr()
        assert not transcript.out
        assert "receipt_write_failed=true" in transcript.err
        return
    receipt = json.loads((root.path / "receipt.json").read_bytes())
    assert receipt["installation_id"] == INSTALLATION
    assert receipt["project"] == installer.LEGACY_PROJECT + "-" + INSTALLATION
    assert receipt["root_inode"] == root.path.stat().st_ino
    assert receipt["state"] == ("running" if failure is None else "cancelled" if failure == "cancel" else "failed")
    assert stat.S_IMODE((root.path / "receipt.json").stat().st_mode) == 0o600
    assert reference.is_dir()
    if failure != "port":
        override = json.loads((root.path / "compose.override.json").read_bytes())
        assert override["services"]["frontend"]["labels"][installer.LABEL] == INSTALLATION
        assert override["networks"]["default"]["labels"][installer.LABEL] == INSTALLATION
    else:
        assert not any(isinstance(item, tuple) and "up" in item for item in events)


def test_concurrent_installs_choose_independent_projects(installer, tmp_path):
    first = installer.Docker("docker", tmp_path / "first", installer.LEGACY_PROJECT + "-" + "1" * 32)
    second = installer.Docker("docker", tmp_path / "second", installer.LEGACY_PROJECT + "-" + "2" * 32)
    assert first.project != second.project
    assert first.config != second.config


@POSIX
def test_bounded_subprocess_output_timeout_and_cancel(installer, tmp_path, monkeypatch):
    env = installer.environment(tmp_path)
    assert installer.run([sys.executable, "-I", "-c", "print('public')"], env=env) == b"public\n"
    with pytest.raises(installer.InstallError, match="command_timeout"):
        installer.run([sys.executable, "-I", "-c", "import time;time.sleep(30)"], env=env, timeout=0.1)
    monkeypatch.setattr(installer, "MAX_OUTPUT", 100)
    with pytest.raises(installer.InstallError, match="command_output_limit"):
        installer.run([sys.executable, "-I", "-c", "print('a'*1000)"], env=env)
    with pytest.raises(KeyboardInterrupt):
        installer.run([sys.executable, "-I", "-c", "raise SystemExit(130)"], env=env)


@POSIX
def test_exited_leader_with_pipe_holding_descendant_times_out_before_owned_teardown(installer, tmp_path):
    pid_file = tmp_path / "owned-child.pid"
    child_code = ("import os,pathlib,signal,sys,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                  "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));time.sleep(30)")
    leader_code = ("import pathlib,subprocess,sys,time\n"
                   "subprocess.Popen([sys.executable,'-I','-c',sys.argv[2],sys.argv[1]])\n"
                   "while not pathlib.Path(sys.argv[1]).exists():time.sleep(0.01)\n")
    started = time.monotonic()
    with pytest.raises(installer.InstallError, match="command_timeout"):
        installer.run([sys.executable, "-I", "-c", leader_code, str(pid_file), child_code],
                      env=installer.environment(tmp_path), timeout=1)
    assert time.monotonic() - started < 5
    child = int(pid_file.read_text())
    # A dead orphan can briefly remain as a zombie until the container init reaps it.
    proc = Path(f"/proc/{child}/stat")
    deadline = time.monotonic() + 2
    while proc.exists() and proc.read_text().split()[2] not in ("Z", "X"):
        assert time.monotonic() < deadline, "owned descendant survived deadline cleanup"
        time.sleep(0.01)


def test_group_signals_all_precede_the_single_leader_reap(installer, monkeypatch):
    events = []
    class Process:
        pid = 424242
        returncode = None
        def wait(self, timeout):
            events.append("reap")
            self.returncode = 0
            return 0
        def poll(self):
            raise AssertionError("poll may reap the reserved leader")
    process = Process()
    def killpg(pid, sig):
        assert pid == process.pid
        assert "reap" not in events, "a group signal followed the leader reap"
        events.append(sig)
    monkeypatch.setattr(installer.os, "killpg", killpg, raising=False)
    monkeypatch.setattr(installer.signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(installer.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(installer, "observe_exit", lambda process: 0)
    installer.stop_process(process)
    assert events == [signal.SIGTERM, 9, "reap"]


def test_exited_leader_is_observed_without_poll_before_owned_teardown(installer, tmp_path, monkeypatch):
    events = []
    class Process:
        pid = 424243
        returncode = None
        stdout = None
        def poll(self):
            raise AssertionError("poll reaps an exited leader before group teardown")
        def wait(self, timeout):
            events.append("reap")
            self.returncode = 0
            return 0
    process = Process()
    def observe(*args):
        events.append("observe_unreaped")
        return SimpleNamespace(si_pid=process.pid, si_code=1, si_status=0)
    def killpg(pid, sig):
        assert "reap" not in events, "a group signal followed the leader reap"
        events.append(sig)
    monkeypatch.setattr(installer.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(installer.os, "waitid", observe, raising=False)
    monkeypatch.setattr(installer.os, "P_PID", 1, raising=False)
    monkeypatch.setattr(installer.os, "WEXITED", 4, raising=False)
    monkeypatch.setattr(installer.os, "WNOHANG", 1, raising=False)
    monkeypatch.setattr(installer.os, "WNOWAIT", 0x1000000, raising=False)
    monkeypatch.setattr(installer.os, "CLD_EXITED", 1, raising=False)
    monkeypatch.setattr(installer.os, "CLD_KILLED", 2, raising=False)
    monkeypatch.setattr(installer.os, "CLD_DUMPED", 3, raising=False)
    monkeypatch.setattr(installer.os, "killpg", killpg, raising=False)
    monkeypatch.setattr(installer.signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(installer.time, "sleep", lambda seconds: None)
    assert installer.run(["fixture"], env=installer.environment(tmp_path), tty=object()) == b""
    assert events[0] == "observe_unreaped"
    assert [event for event in events if event != "observe_unreaped"] == [signal.SIGTERM, 9, "reap"]


@pytest.mark.parametrize("outcome", ["normal", "nonzero", "timeout", "cancel", "teardown_failure"])
def test_owned_teardown_preserves_primary_and_reaps_last(installer, tmp_path, monkeypatch, outcome):
    events = []
    class Process:
        pid = 424244
        returncode = None
        stdout = None
        def poll(self):
            raise AssertionError("poll forbidden before teardown")
        def wait(self, timeout):
            events.append("reap")
            if outcome == "teardown_failure":
                raise subprocess.TimeoutExpired("fixture", timeout)
            self.returncode = 0
            return 0
    process = Process()
    states = iter([None, 0, 0] if outcome == "timeout" else
                  [7, 7, 7] if outcome in ("nonzero", "teardown_failure") else
                  [130, 130, 130] if outcome == "cancel" else [0, 0, 0])
    monkeypatch.setattr(installer, "observe_exit", lambda process: next(states))
    monkeypatch.setattr(installer.subprocess, "Popen", lambda *a, **k: process)
    def killpg(pid, sig):
        assert "reap" not in events
        events.append(sig)
    monkeypatch.setattr(installer.os, "killpg", killpg, raising=False)
    monkeypatch.setattr(installer.signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(installer.time, "sleep", lambda seconds: None)
    arguments = dict(env=installer.environment(tmp_path), tty=object(), timeout=-1 if outcome == "timeout" else 2,
                     status="fixture_failed")
    if outcome == "normal":
        assert installer.run(["fixture"], **arguments) == b""
    else:
        expected = KeyboardInterrupt if outcome == "cancel" else installer.InstallError
        with pytest.raises(expected) as caught:
            installer.run(["fixture"], **arguments)
        if outcome != "cancel":
            assert str(caught.value) == ("command_timeout" if outcome == "timeout" else "fixture_failed")
        if outcome == "teardown_failure":
            assert caught.value.secondary == ("process_reap_failed",)
    assert events == [signal.SIGTERM, 9, "reap"]


def test_lost_child_ownership_prohibits_all_group_signals_and_reaping(installer, monkeypatch):
    process = SimpleNamespace(pid=424245, wait=forbidden, poll=forbidden)
    def lost(process):
        raise ChildProcessError
    monkeypatch.setattr(installer, "observe_exit", lost)
    monkeypatch.setattr(installer.os, "killpg", forbidden, raising=False)
    assert installer.stop_process(process) == ("process_ownership_lost",)


@pytest.mark.parametrize("failure", ["install", "restore", "interrupted_without_guard"])
def test_signal_guard_failures_preserve_primary_and_report_cleanup_required(installer, tmp_path, monkeypatch, failure):
    process = SimpleNamespace(pid=424246, returncode=None, stdout=None)
    events = []
    def reap(timeout):
        events.append("reap")
        process.returncode = 7
        return 7
    process.wait = reap
    monkeypatch.setattr(installer.subprocess, "Popen", lambda *a, **k: process)
    monkeypatch.setattr(installer, "observe_exit", lambda process: 7)
    def killpg(pid, sig):
        assert "reap" not in events
        events.append(sig)
    monkeypatch.setattr(installer.os, "killpg", killpg, raising=False)
    monkeypatch.setattr(installer.signal, "SIGKILL", 9, raising=False)
    installations = []
    def signal_handler(signum, handler):
        if failure != "restore" or len(installations) >= 2:
            raise ValueError("fixture handler API failure")
        installations.append(signum)
    monkeypatch.setattr(installer.signal, "signal", signal_handler)
    if failure == "interrupted_without_guard":
        def interrupted(process):
            raise KeyboardInterrupt
        monkeypatch.setattr(installer, "stop_process", interrupted)
    with pytest.raises(installer.InstallError, match="fixture_failed") as caught:
        installer.run(["fixture"], env=installer.environment(tmp_path), tty=object(), status="fixture_failed")
    expected = "process_signal_restore_failed" if failure == "restore" else "process_signal_guard_failed"
    assert expected in caught.value.secondary
    if failure == "interrupted_without_guard":
        assert "process_cleanup_interrupted" in caught.value.secondary
        assert "process_reap_failed" in caught.value.secondary
    else:
        assert events == [signal.SIGTERM, 9, "reap"]


@POSIX
@pytest.mark.parametrize("cancellation", ["SIGINT", "SIGTERM"])
@pytest.mark.parametrize("primary", ["timeout", "none"])
def test_real_cancellation_during_teardown_finishes_kill_and_single_reap(tmp_path, cancellation, primary):
    code = r'''
import importlib.util,json,os,signal,subprocess,sys,time
from pathlib import Path
spec=importlib.util.spec_from_file_location('fixture',sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
pidfile=Path(sys.argv[2]); cancel=getattr(signal,sys.argv[3]); primary=sys.argv[4]
signal.signal(signal.SIGTERM,lambda *args:(_ for _ in ()).throw(KeyboardInterrupt()))
actual_popen=subprocess.Popen; actual_killpg=os.killpg; events=[]; children=[]
def create(*args,**kwargs):
 p=actual_popen(*args,**kwargs);children.append(p)
 deadline=time.monotonic()+2
 while not pidfile.exists():
  if time.monotonic()>deadline:raise AssertionError('owned child not ready')
  time.sleep(0.01)
 actual_wait=p.wait
 def reap(timeout):events.append('reap');return actual_wait(timeout=timeout)
 p.wait=reap
 return p
def group_signal(pid,sig):
 assert 'reap' not in events
 events.append(int(sig))
 try:actual_killpg(pid,sig)
 finally:
  if sig==signal.SIGTERM:os.kill(os.getpid(),cancel)
m.subprocess.Popen=create;m.os.killpg=group_signal
child=("import os,pathlib,signal,sys,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
       "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));time.sleep(float(sys.argv[2]))")
result=0
try:
 m.run([sys.executable,'-I','-c',child,str(pidfile),'30' if primary=='timeout' else '0'],
       env=m.environment(pidfile.parent),timeout=0.15)
 raise AssertionError('remembered cancellation was lost')
except m.InstallError as e:
 assert primary=='timeout' and str(e)=='command_timeout'
 assert 'process_cleanup_cancelled' in e.secondary
except KeyboardInterrupt as e:
 assert primary=='none'
 assert 'process_cleanup_cancelled' in e.secondary
 result=130
assert events==[int(signal.SIGTERM),int(signal.SIGKILL),'reap'],events
p=children[0]
assert p.returncode is not None
assert not Path('/proc/'+pidfile.read_text()).exists()
try:os.waitid(os.P_PID,p.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
except ChildProcessError:pass
else:raise AssertionError('owned leader was not finally reaped')
print('OWNED_TEARDOWN_COMPLETE')
raise SystemExit(result)
'''
    process = subprocess.Popen([sys.executable, "-I", "-c", code, str(SCRIPT), str(tmp_path / "owned.pid"),
                                cancellation, primary], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    try:
        output, error = process.communicate(timeout=8)
        assert process.returncode == (130 if primary == "none" else 0), (output, error)
        assert output.strip() == b"OWNED_TEARDOWN_COMPLETE"
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)


@pytest.mark.parametrize("defect", ["discovery", "verify", "remove"])
def test_cleanup_report_retains_failures_and_attempts_independent_owned_resources(
        installer, tmp_path, monkeypatch, defect):
    docker = installer.Docker("docker", tmp_path, "project")
    events = []
    def discover(kind, *filters):
        if kind == "container" and defect == "discovery":
            raise installer.InstallError("docker_failed")
        return [CID] if kind == "container" else [NID]
    def owned(kind, identifier, installation):
        events.append(("inspect", kind, identifier))
        if kind == "container" and defect == "verify":
            raise installer.InstallError("docker_ownership_mismatch")
        return {}
    def call(*args, **kwargs):
        events.append(args)
        if args[0] == "container" and defect == "remove":
            raise installer.InstallError("docker_failed")
        return b""
    monkeypatch.setattr(docker, "identifiers", discover)
    monkeypatch.setattr(docker, "owned", owned)
    monkeypatch.setattr(docker, "call", call)
    report = docker.cleanup(INSTALLATION, known_containers=(CID,))
    assert report["required"] is True
    assert report["errors"]
    assert report["removed"]["networks"] == [NID]
    assert events[-3:] == [("inspect", "network", NID), ("inspect", "network", NID), ("network", "rm", NID)]
    if defect == "discovery":
        assert report["removed"]["containers"] == [CID]
    else:
        assert report["retained"]["containers"] == [CID]


def test_cleanup_revalidates_ownership_immediately_before_removal(installer, tmp_path, monkeypatch):
    docker = installer.Docker("docker", tmp_path, "project")
    calls = []
    monkeypatch.setattr(docker, "identifiers", lambda kind, *args: [CID] if kind == "container" else [])
    def owned(*args):
        calls.append("inspect")
        if len(calls) == 2:
            raise installer.InstallError("docker_ownership_mismatch")
    monkeypatch.setattr(docker, "owned", owned)
    monkeypatch.setattr(docker, "call", forbidden)
    report = docker.cleanup(INSTALLATION)
    assert report["owned"]["containers"] == [CID]
    assert report["retained"]["containers"] == [CID]
    assert report["required"] is True


@pytest.mark.parametrize("phase", ["receipt", "receipt_cleanup_interrupted", "cleanup_after_http",
                                   "cleanup_after_up", "receipt_with_primary"])
def test_demo_interruptions_preserve_primary_and_report_known_retained_ids(root, installer, monkeypatch, capsys, phase):
    extra = "d" * 64
    operations = []
    class Docker(installer.Docker):
        cleaning = False
        def refuse_existing(self):
            pass
        def call(self, *args, **kwargs):
            operations.append(args)
            if "up" in args and phase == "cleanup_after_up":
                raise installer.InstallError("primary_up_failed")
            return b""
        def identifiers(self, kind, *filters):
            if kind == "container":
                return [CID, extra] if self.cleaning else [CID]
            return [NID]
        def owned(self, kind, identifier, installation):
            if self.cleaning and phase in ("receipt_cleanup_interrupted", "cleanup_after_http", "cleanup_after_up"):
                raise KeyboardInterrupt
            return {"NetworkSettings": {"Ports": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}},
                    "State": {"Health": {"Status": "healthy"}}}
        def cleanup(self, *args, **kwargs):
            operations.append(("cleanup_started",))
            self.cleaning = True
            return super().cleanup(*args, **kwargs)
    monkeypatch.setattr(installer, "Docker", Docker)
    monkeypatch.setattr(installer, "port_available", lambda: None)
    monkeypatch.setattr(installer, "validate_manifest", lambda *a, **k: None)
    def http():
        if phase in ("cleanup_after_http", "receipt_with_primary"):
            raise installer.InstallError("primary_http_failed")
    monkeypatch.setattr(installer, "check_demo_http", http)
    if phase.startswith("receipt"):
        def interrupt_publication(*args):
            raise KeyboardInterrupt
        monkeypatch.setattr(installer, "publish_receipt", interrupt_publication)
    expected = KeyboardInterrupt if phase in ("receipt", "receipt_cleanup_interrupted") else installer.InstallError
    with pytest.raises(expected) as caught:
        installer.start_demo(root, root.path / "reference", "fixture_docker", INSTALLATION)
    if isinstance(caught.value, installer.InstallError):
        assert str(caught.value) == ("primary_up_failed" if phase == "cleanup_after_up" else "primary_http_failed")
    assert ("cleanup_started",) in operations
    terminal = capsys.readouterr()
    assert not terminal.out
    assert "status=running" not in terminal.err
    if phase.startswith("receipt"):
        assert "receipt_write_failed=true" in terminal.err
        assert not (root.path / "receipt.json").exists()
    if phase in ("receipt_cleanup_interrupted", "cleanup_after_http", "cleanup_after_up"):
        assert "cleanup_required=true" in terminal.err
        assert "cleanup_interrupted=true" in terminal.err
        receipt = root.path / "receipt.json"
        evidence = terminal.err + (receipt.read_text() if receipt.exists() else "")
        assert CID in evidence and extra in evidence
        if phase != "cleanup_after_up":
            assert NID in evidence
        assert not any("rm" in args for args in operations)
        if phase != "receipt_cleanup_interrupted":
            assert "cleanup_interrupted" in caught.value.secondary
    else:
        assert ("container", "rm", "--force", CID) in operations
        assert ("network", "rm", NID) in operations
    if phase == "receipt_with_primary":
        assert "receipt_interrupted" in caught.value.secondary


def test_receipt_publication_never_overwrites_existing_receipt(root, installer):
    root.write("receipt.json", b"retain")
    with pytest.raises(FileExistsError):
        installer.publish_receipt(root, {"state": "fixture"})
    assert (root.path / "receipt.json").read_bytes() == b"retain"
    assert (root.path / "receipt.pending.json").exists()


def test_shutdown_commands_preserve_docker_environment_isolation(root, installer, monkeypatch, capsys):
    monkeypatch.setattr(installer, "preflight", lambda *a: ("/usr/bin/docker", None))
    monkeypatch.setattr(installer, "Root", lambda path: root)
    monkeypatch.setattr(installer, "download", lambda root: Path("unused"))
    monkeypatch.setattr(installer, "extract_reference", lambda *a: Path("unused"))
    monkeypatch.setattr(installer, "start_demo", lambda *a: (CID, [NID]))
    monkeypatch.setattr(installer, "executable", lambda name: "/usr/bin/env" if name == "env" else forbidden())
    assert installer.main(["demo", "--directory", str(root.path)]) == 0
    commands = [shlex.split(line.split(": ", 1)[1]) for line in capsys.readouterr().out.splitlines() if ": " in line]
    assert len(commands) == 2
    for command in commands:
        assert command[:2] == ["/usr/bin/env", "-i"]
        docker_position = command.index("/usr/bin/docker")
        assignments = dict(item.split("=", 1) for item in command[2:docker_position])
        assert assignments == installer.environment(root.path / "docker-config")
        assert command[docker_position + 1:docker_position + 5] == [
            "--host", "unix:///var/run/docker.sock", "--config", str(root.path / "docker-config")]
        assert command[-1] in (CID, NID)


def test_download_binary_stream_is_separate_from_bounded_diagnostics(root, installer, monkeypatch):
    body = b"public binary fixture" * 1024
    monkeypatch.setattr(installer, "ARCHIVE_SHA256", hashlib.sha256(body).hexdigest())
    monkeypatch.setattr(installer, "MAX_OUTPUT", 16)
    preamble = r'''
import io,socket,urllib.request
def forbidden(*args,**kwargs):raise AssertionError('socket forbidden')
socket.socket=forbidden
socket.create_connection=forbidden
class Response:
 status=200
 headers={}
 def __init__(self):self.body=io.BytesIO(BODY)
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def geturl(self):return URL
 def read1(self,size):return self.body.read(size)
class Opener:
 def open(self,*args,**kwargs):return Response()
urllib.request.build_opener=lambda *args:Opener()
'''
    monkeypatch.setattr(installer, "WORKER_SOURCE", "BODY=" + repr(body) + "\n" + preamble + installer.WORKER_SOURCE)
    downloaded = installer.download(root)
    assert downloaded.read_bytes() == body
    assert not (root.path / "download.part").exists()
    assert downloaded.stat().st_nlink == 1


@pytest.mark.parametrize("hops", [5, 6])
def test_real_worker_enforces_total_redirect_limit_even_for_same_url(root, installer, monkeypatch, hops):
    body = b"redirect fixture"
    monkeypatch.setattr(installer, "ARCHIVE_SHA256", hashlib.sha256(body).hexdigest())
    preamble = r'''
import io,socket,urllib.request
def forbidden(*args,**kwargs):raise AssertionError('socket forbidden')
socket.socket=forbidden
socket.create_connection=forbidden
class Response:
 status=200
 headers={}
 def __init__(self):self.body=io.BytesIO(BODY)
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def geturl(self):return URL
 def read1(self,size):return self.body.read(size)
class Opener:
 def __init__(self,redirect):self.redirect=redirect
 def open(self,request,**kwargs):
  for _ in range(HOPS):
   request=self.redirect.redirect_request(request,None,302,'',{},URL)
   assert request is not None
  return Response()
urllib.request.build_opener=lambda *handlers:Opener(handlers[-1])
'''
    source = "BODY=" + repr(body) + "\nHOPS=" + repr(hops) + "\n" + preamble + installer.WORKER_SOURCE
    monkeypatch.setattr(installer, "WORKER_SOURCE", source)
    if hops == 5:
        assert installer.download(root).read_bytes() == body
    else:
        with pytest.raises(installer.InstallError, match="download_failed") as caught:
            installer.download(root)
        assert caught.value.returncode == 23
        assert not (root.path / "download.tar.gz").exists()
    assert not (root.path / "download.part").exists()
    assert not (root.path / "reference").exists()


def test_parent_redirect_helper_counts_repeated_urls(installer):
    handler = installer.HTTPSRedirect()
    request = installer.urllib.request.Request(installer.ARCHIVE_URL)
    for _ in range(5):
        request = handler.redirect_request(request, None, 302, "", {}, installer.ARCHIVE_URL)
    with pytest.raises(installer.InstallError, match="download_failed"):
        handler.redirect_request(request, None, 302, "", {}, installer.ARCHIVE_URL)


@pytest.mark.parametrize("receipt_write_failure", [False, True])
def test_cleanup_failure_is_visible_with_discovered_ids_and_primary_retained(
        installer, tmp_path, monkeypatch, capsys, receipt_write_failure):
    class FixtureRoot:
        path = tmp_path
        identity = SimpleNamespace(st_dev=1, st_ino=2)
        def check(self):
            pass
        def mkdir(self, relative):
            target = self.path / relative
            target.mkdir(mode=0o700)
            return target
        def write(self, relative, raw):
            if relative == "receipt.json" and receipt_write_failure:
                raise PermissionError("fixture receipt cannot be written")
            (self.path / relative).write_bytes(raw)
    class Docker:
        def __init__(self, path, config, project):
            self.project = project
        def refuse_existing(self):
            pass
        def call(self, *args, **kwargs):
            raise installer.InstallError("primary_up_failed")
        def identifiers(self, kind, *filters):
            return [CID] if kind == "container" else [NID]
        def cleanup(self, installation, **kwargs):
            report = installer.cleanup_report()
            report["required"] = True
            report["errors"] = [{"operation": "remove_container", "status": "removal_failed"}]
            for section in ("discovered", "owned", "retained"):
                report[section] = {"containers": [CID], "networks": [NID]}
            return report
    monkeypatch.setattr(installer, "Docker", Docker)
    monkeypatch.setattr(installer, "port_available", lambda: None)
    monkeypatch.setattr(installer, "validate_manifest", lambda *args, **kwargs: None)
    monkeypatch.setattr(installer, "publish_receipt", lambda root, receipt:
                        root.write("receipt.json", json.dumps(receipt).encode()))
    with pytest.raises(installer.InstallError, match="primary_up_failed"):
        installer.start_demo(FixtureRoot(), tmp_path / "reference", "docker", INSTALLATION)
    receipt = tmp_path / "receipt.json"
    terminal = capsys.readouterr().err
    evidence = (receipt.read_text() if receipt.exists() else "") + terminal
    assert "cleanup_required" in evidence
    assert "removal_failed" in evidence
    assert CID in evidence and NID in evidence
    if receipt_write_failure:
        assert "receipt" in terminal and "failed" in terminal


@POSIX
@pytest.mark.parametrize("phase", ["open", "read", "trickle"])
def test_blocked_download_hits_external_deadline_without_extraction(tmp_path, phase):
    code = r"""
import importlib.util,sys,time
from pathlib import Path
spec=importlib.util.spec_from_file_location('fixture',sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.DOWNLOAD_TIMEOUT_SECONDS=0.15
m.WORKER_SOURCE='PHASE='+repr(sys.argv[3])+'\n'+r'''
import urllib.request,socket,time
def forbidden(*args,**kwargs):raise AssertionError('real socket forbidden')
socket.socket=forbidden
socket.create_connection=forbidden
class Response:
 status=200
 headers={}
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def geturl(self):return URL
 def read1(self,size):
  time.sleep(30 if PHASE=='read' else 0.03)
  return b'x'
class Opener:
 def open(self,*args,**kwargs):
  if PHASE=='open':time.sleep(30)
  return Response()
urllib.request.build_opener=lambda *args:Opener()
''' + m.WORKER_SOURCE
root=m.Root(Path(sys.argv[2]))
try:
 try:m.download(root)
 except m.InstallError as e:
  assert str(e)=='download_timeout';print('EXTERNAL_DEADLINE_OK')
 else:raise AssertionError('download unexpectedly returned')
 assert not (root.path/'reference').exists()
finally:root.close()
"""
    process = subprocess.Popen([sys.executable, "-I", "-c", code, str(SCRIPT), str(tmp_path / "bounded"), phase],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=True)
    try:
        output, error = process.communicate(timeout=3)
        assert process.returncode == 0, (output, error)
        assert output.strip() == b"EXTERNAL_DEADLINE_OK"
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)


@POSIX
def test_real_controlling_pty_is_used_despite_piped_stdin(installer, tmp_path):
    import pty
    master, slave = pty.openpty()
    code = """
import fcntl, importlib.util, os, sys, termios
from pathlib import Path
from types import SimpleNamespace
os.setsid()
fd = int(sys.argv[2])
fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
assert sys.stdin.read() == 'verified launcher bytes'
spec=importlib.util.spec_from_file_location('fixture', sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.executable=lambda name:'/usr/bin/git'
actual=m.run
m.run=lambda command,**kwargs: b'git version 2.45.0\\n' if '--version' in command else b''
tool, tty=m.preflight(SimpleNamespace(mode='prepare-production'),Path(sys.argv[3]),'c'*32)
m.run=actual
m.run([sys.executable,'-I','-c',"import os;assert all(os.isatty(x) for x in (0,1,2));print('PTY_HANDOFF_OK')"],
      env=m.environment(Path(sys.argv[3]).parent),tty=tty)
try:
 m.run([sys.executable,'-I','-c','raise SystemExit(130)'],env=m.environment(Path(sys.argv[3]).parent),tty=tty)
 raise AssertionError('cancel was swallowed')
except KeyboardInterrupt:
 print('PTY_CANCEL_OK')
tty.close()
"""
    try:
        process = subprocess.Popen([sys.executable, "-I", "-c", code, str(SCRIPT), str(slave), str(tmp_path / "new")],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   pass_fds=(slave,))
        output, error = process.communicate(b"verified launcher bytes", timeout=20)
        assert process.returncode == 0, (output, error)
        assert output.strip() == b"PTY_CANCEL_OK"
        assert b"PTY_HANDOFF_OK" in os.read(master, 4096)
        assert not (tmp_path / "new").exists()
    finally:
        os.close(slave)
        os.close(master)


@POSIX
def test_sigterm_cli_cancellation_is_130_without_persistent_root(tmp_path):
    # Execute the real entry point but keep preflight in an owned fixture process.
    code = """
import runpy, signal, sys
m=runpy.run_path(sys.argv[1],run_name='fixture')
def wait(*args):
 print('READY',flush=True)
 signal.pause()
m['main'].__globals__['preflight']=wait
signal.signal(signal.SIGTERM,lambda *args:(_ for _ in ()).throw(KeyboardInterrupt()))
raise SystemExit(m['main'](['demo','--directory',sys.argv[2]]))
"""
    process = subprocess.Popen([sys.executable, "-I", "-c", code, str(SCRIPT), str(tmp_path / "new")],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        assert process.stdout.readline() == b"READY\n"
        process.send_signal(signal.SIGTERM)
        _, error = process.communicate(timeout=10)
        assert process.returncode == 130
        assert error.strip() == b"status=cancelled"
        assert not (tmp_path / "new").exists()
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
