"""Opt-in real installer runtime proof against the immutable public application.

This component fixture prepares a real unconfigured kit from the pinned Git
checkout. Archive authenticity/extraction is covered separately; no transport,
archive hash, source files, Docker client or installer operation is replaced.
"""

import hashlib
import http.client
import importlib.util
import json
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
REVISION = "bc8103a934adb5c9ced4cfbc3dc03c2819390fc8"
TREE = "6391fdf92a6e42b9e2f2af8b6c6a4c20f7aa5a27"
SOURCE_FILES = 793
OPT_IN = "SHADAI_COMMUNITY_INSTALL_DOCKER_TESTS"
REFERENCE = "SHADAI_COMMUNITY_INSTALL_REFERENCE"


def _installer():
    spec = importlib.util.spec_from_file_location("community_install_physical", ROOT / "scripts/install-community.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _verify_source(installer, root, checkout, git, home):
    assert checkout.is_absolute() and checkout.is_dir() and not checkout.is_symlink()
    assert installer.APP_REVISION == REVISION and installer.APP_TREE == TREE
    environment = installer.git_environment(home)
    installer.verify_checkout(root, git, checkout, environment)
    listing = installer.run(
        [*installer.git_command(git), "--no-replace-objects", "-C", str(checkout),
         "ls-tree", "-rz", "--full-tree", "HEAD"], env=environment,
    )
    snapshot = {}
    for record in filter(None, listing.split(b"\0")):
        metadata, raw_name = record.split(b"\t", 1)
        mode, kind, object_id = metadata.split()
        relative = installer.safe_name(raw_name.decode("ascii"))
        candidate = checkout / relative
        info = candidate.lstat()
        assert mode in (b"100644", b"100755") and kind == b"blob"
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        raw = candidate.read_bytes()
        assert hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest() == object_id.decode()
        snapshot[relative] = hashlib.sha256(raw).hexdigest()
    assert len(snapshot) == SOURCE_FILES
    return snapshot


def _prepare_reference(installer, root, checkout, home):
    reference = root.path / "reference"
    program = (
        "import sys; from pathlib import Path; "
        "sys.path.insert(0, str(Path(sys.argv[1]) / 'src')); "
        "from shadai.deploy import production; "
        "assert Path(production.__file__).resolve().is_relative_to(Path(sys.argv[1]).resolve()); "
        "production.prepare(Path(sys.argv[1]), Path(sys.argv[2]))"
    )
    root.check()
    installer.run([sys.executable, "-I", "-B", "-c", program, str(checkout), str(reference)],
                  env=installer.environment(home), timeout=120)
    installer.validate_manifest(reference, configured=False)
    return reference


def _request(path, method="GET"):
    connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=3)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        body = response.read(1024 * 1024 + 1)
        assert len(body) <= 1024 * 1024
        return response.status, {key.lower(): value for key, value in response.getheaders()}, body
    finally:
        connection.close()


def _public_http_proof():
    evidence = {}
    html = None
    for path, method, expected in (
        ("/healthz", "GET", 200), ("/", "GET", 200),
        ("/runtime-mode.js?proof=uncached", "GET", 200),
        *((path, method, 404) for path in ("/api", "/api/", "/api/v1/events?tenant=synthetic")
          for method in ("GET", "POST", "HEAD")),
    ):
        status, headers, body = _request(path, method)
        evidence[method + " " + path] = {"status": status, "headers": headers,
                                       "body_sha256": hashlib.sha256(body).hexdigest()}
        assert status == expected
        directives = {part.strip() for part in headers["content-security-policy"].split(";")}
        assert {"connect-src 'none'", "script-src 'self'", "frame-ancestors 'none'"} <= directives
        assert headers["x-frame-options"] == "DENY" and headers["x-content-type-options"] == "nosniff"
        if path.startswith("/runtime-mode.js"):
            assert body == b"window.__SHADAI_DEMO_ONLY__ = true;\n"
            assert "no-cache" in headers["cache-control"]
        elif path == "/":
            assert b"/runtime-mode.js" in body and re.search(rb"/assets/[^\"]+", body)
            html = body
        elif path.startswith("/api"):
            assert "application/json" in headers["content-type"]
            assert body == (b"" if method == "HEAD" else b'{"error":"community_demo_only"}\n')
    assets = re.findall(rb'(?:src|href)="(/assets/[^\"]+)"', html)
    assert assets
    for asset in assets:
        path = asset.decode("ascii")
        status, headers, body = _request(path)
        assert status == 200 and body
        assert "connect-src 'none'" in headers["content-security-policy"]
        evidence["GET " + path] = {"status": status, "headers": headers,
                                   "body_sha256": hashlib.sha256(body).hexdigest()}
    return evidence


def _assert_removed(docker, installer, installation, containers, networks):
    for kind, known in (("container", containers), ("network", networks), ("volume", ())):
        for identifier in known:
            assert re.fullmatch("[0-9a-f]{64}", identifier)
            assert not docker.identifiers(kind, "id=" + identifier), "known resource retained: " + identifier
        for criterion in ("label=" + installer.LABEL + "=" + installation,
                          "label=com.docker.compose.project=" + docker.project):
            assert not docker.identifiers(kind, criterion), "owned " + kind + " resources retained"


def _finish_proof(docker, installer, installation, containers, networks, evidence, primary=None):
    failures = [primary] if primary is not None else []
    try:
        report = docker.cleanup(installation, known_containers=containers, known_networks=networks)
        evidence["cleanup"] = report
        assert report["required"] is False and not report["errors"]
        assert report["retained"] == {"containers": [], "networks": []}
        assert set(containers) <= set(report["removed"]["containers"])
        assert set(networks) <= set(report["removed"]["networks"])
    except BaseException as exc:
        failures.append(exc)
    try:
        _assert_removed(docker, installer, installation, containers, networks)
        evidence["owned_resources_absent"] = True
    except BaseException as exc:
        failures.append(exc)
    evidence["failures"] = [type(error).__name__ for error in failures]
    if len(failures) == 1:
        raise failures[0]
    if failures:
        raise BaseExceptionGroup("installer proof and owned cleanup failures", failures)


def _record_proof(root, evidence, failure=None):
    try:
        root.write("physical-proof.json", (json.dumps(evidence, sort_keys=True, indent=2) + "\n").encode())
    except BaseException as exc:
        if failure is not None:
            raise BaseExceptionGroup("installer proof and evidence persistence failures", [failure, exc]) from None
        raise
    if failure is not None:
        raise failure


def test_actual_installer_starts_pinned_frontend_and_removes_only_owned_resources():
    if os.environ.get(OPT_IN) != "1":
        pytest.skip("explicit isolated installer Docker proof opt-in")
    assert sys.platform == "linux" and os.geteuid() != 0, "explicit proof requires a non-root Linux host"
    checkout = Path(os.environ[REFERENCE])
    installer = _installer()
    installation = secrets.token_hex(16)
    artifacts = ROOT / "artifacts/krb5-physical-proof"
    artifacts.mkdir(parents=True, exist_ok=True)
    parent = Path(tempfile.mkdtemp(prefix="community-installer-", dir=artifacts))
    assert parent.stat().st_uid == os.geteuid() and stat.S_IMODE(parent.stat().st_mode) == 0o700
    destination = parent / "installation"
    # Real preflight refuses busy ports, legacy/project collisions and unsafe CLIs
    # before Root creates any installation. It pins the system Unix daemon.
    docker_path, terminal = installer.preflight(SimpleNamespace(mode="demo"), destination, installation)
    assert terminal is None
    root = installer.Root(destination)
    evidence = {"source_revision": REVISION, "source_tree": TREE, "installation_id": installation}
    try:
        home = root.mkdir("fixture-home")
        git = installer.executable("git")
        snapshot = _verify_source(installer, root, checkout, git, home)
        evidence["public_source_files"] = len(snapshot)
        reference = _prepare_reference(installer, root, checkout, home)
        for relative, expected in snapshot.items():
            candidate = reference / "source" / relative
            assert hashlib.sha256(candidate.read_bytes()).hexdigest() == expected
        nginx = reference / "source/deploy/demo/nginx.conf"
        assert stat.S_IMODE(nginx.stat().st_mode) == 0o644
        evidence["nginx_host_mode"] = "0644"
        project = installer.LEGACY_PROJECT + "-" + installation
        assert re.fullmatch(r"shadai-community-demo-[0-9a-f]{32}", project)
        docker = installer.Docker(docker_path, root.path / "docker-config", project)
        assert docker.config != Path.home() / ".docker" and docker.env == installer.environment(docker.config)
        evidence["project"] = project
        containers, networks, primary = [], [], None
        try:
            container, networks = installer.start_demo(root, reference, docker_path, installation)
            containers = [container]
            assert re.fullmatch("[0-9a-f]{64}", container)
            assert networks and all(re.fullmatch("[0-9a-f]{64}", item) for item in networks)
            receipt = json.loads((root.path / "receipt.json").read_bytes())
            assert receipt["state"] == "running" and receipt["installation_id"] == installation
            assert receipt["project"] == project and receipt["container_id"] == container
            assert receipt["network_ids"] == networks and receipt["cleanup"]["required"] is False
            assert receipt["root_device"] == root.identity.st_dev and receipt["root_inode"] == root.identity.st_ino
            assert stat.S_IMODE(docker.config.stat().st_mode) == 0o700
            detail = docker.owned("container", container, installation)
            assert docker.identifiers("container", "label=com.docker.compose.project=" + project) == containers
            assert not docker.identifiers("volume", "label=com.docker.compose.project=" + project)
            assert detail["Config"]["User"] == "101:101"
            assert detail["State"]["Health"]["Status"] == "healthy"
            assert detail["NetworkSettings"]["Ports"] == {
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
            }
            host = detail["HostConfig"]
            assert host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"] and not host["CapAdd"]
            assert host["SecurityOpt"] == ["no-new-privileges:true"] and not host["Privileged"]
            mount, = detail["Mounts"]
            assert mount["Type"] == "bind" and mount["Source"] == str(nginx)
            assert mount["Destination"] == "/etc/nginx/nginx.conf" and mount["RW"] is False
            process = docker.call("exec", "--user", "101:101", container, "cat", "/proc/1/status").decode()
            assert re.search(r"^Uid:\s+101\s+101\s+101\s+101$", process, re.MULTILINE)
            mounted_config = docker.call("exec", "--user", "101:101", container, "cat", "/etc/nginx/nginx.conf")
            assert mounted_config == nginx.read_bytes()
            docker.call("exec", "--user", "101:101", container, "nginx", "-t", "-q", "-c", "/etc/nginx/nginx.conf")
            evidence["uid101_read_and_nginx_test"] = True
            image_id = detail["Image"]
            assert re.fullmatch("sha256:[0-9a-f]{64}", image_id)
            image, = json.loads(docker.call("image", "inspect", image_id))
            assert image["Id"] == image_id and detail["Config"]["Env"] == image["Config"]["Env"]
            evidence["image"] = {key: image[key] for key in ("Id", "Architecture", "Os", "Config")}
            evidence["container"] = {key: detail[key] for key in ("Id", "Image", "Config", "HostConfig", "Mounts")}
            evidence["networks"] = [docker.owned("network", item, installation) for item in networks]
            config = json.loads(docker.call(
                "compose", "--project-name", project, "--project-directory", str(reference / "source"),
                "--env-file", str(root.path / "empty.env"), "-f", str(reference / "source/docker-compose.demo.yml"),
                "-f", str(root.path / "compose.override.json"), "config", "--format", "json",
            ))
            assert set(config["services"]) == {"frontend"} and not config.get("volumes")
            assert config["services"]["frontend"]["build"]["context"] == str(reference / "source/frontend")
            evidence["compose_config"] = config
            evidence["http"] = _public_http_proof()
            # Recheck the independently checked-out public tree after the build.
            assert _verify_source(installer, root, checkout, git, home) == snapshot
        except BaseException as exc:
            primary = exc
        finally:
            failure = None
            try:
                _finish_proof(docker, installer, installation, containers, networks, evidence, primary)
            except BaseException as exc:
                failure = exc
            # Retain this private root and exact evidence for the existing CI
            # artifact step; never recursively delete populated directories.
            _record_proof(root, evidence, failure)
    finally:
        root.close()


@pytest.mark.parametrize("secondary", ["cleanup", "retained", "both"])
def test_proof_preserves_primary_and_every_cleanup_failure(monkeypatch, secondary):
    primary = RuntimeError("primary runtime failure")
    cleanup_error = ValueError("cleanup failed")
    removal_error = AssertionError("resource retained")

    def cleanup(*args, **kwargs):
        if secondary in ("cleanup", "both"):
            raise cleanup_error
        return {"required": False, "errors": [], "retained": {"containers": [], "networks": []},
                "removed": {"containers": [], "networks": []}}

    def removed(*args):
        if secondary in ("retained", "both"):
            raise removal_error

    monkeypatch.setattr(sys.modules[__name__], "_assert_removed", removed)
    with pytest.raises(ExceptionGroup) as caught:
        _finish_proof(SimpleNamespace(cleanup=cleanup), None, "a" * 32, [], [], {}, primary)
    assert caught.value.exceptions[0] is primary
    assert caught.value.exceptions[1:] == tuple(
        error for condition, error in ((secondary in ("cleanup", "both"), cleanup_error),
                                      (secondary in ("retained", "both"), removal_error)) if condition
    )


def test_owned_absence_checks_full_ids_and_each_installation_and_project_label():
    calls = []
    docker = SimpleNamespace(project="unique-project", identifiers=lambda *args: calls.append(args) or [])
    installer = SimpleNamespace(LABEL="installation-label")
    _assert_removed(docker, installer, "token", ["a" * 64], ["b" * 64])
    assert calls == [
        ("container", "id=" + "a" * 64), ("container", "label=installation-label=token"),
        ("container", "label=com.docker.compose.project=unique-project"),
        ("network", "id=" + "b" * 64), ("network", "label=installation-label=token"),
        ("network", "label=com.docker.compose.project=unique-project"),
        ("volume", "label=installation-label=token"), ("volume", "label=com.docker.compose.project=unique-project"),
    ]


def test_evidence_failure_preserves_the_original_failure():
    primary = RuntimeError("primary proof failure")
    evidence_error = OSError("evidence write failed")

    def write(*args):
        raise evidence_error

    with pytest.raises(ExceptionGroup) as caught:
        _record_proof(SimpleNamespace(write=write), {}, primary)
    assert caught.value.exceptions == (primary, evidence_error)


def test_default_proof_skips_before_loading_installer_or_accessing_host(monkeypatch):
    monkeypatch.delenv(OPT_IN, raising=False)

    def forbidden():
        raise AssertionError("host access before opt-in")

    monkeypatch.setattr(sys.modules[__name__], "_installer", forbidden)
    with pytest.raises(pytest.skip.Exception):
        test_actual_installer_starts_pinned_frontend_and_removes_only_owned_resources()


def test_explicit_proof_requires_linux_and_never_skips(monkeypatch):
    monkeypatch.setenv(OPT_IN, "1")
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(AssertionError, match="requires a non-root Linux host"):
        test_actual_installer_starts_pinned_frontend_and_removes_only_owned_resources()


@pytest.mark.parametrize("corruption", ["bytes", "tree-mode", "blob-kind", "file-count"])
def test_reference_verification_refuses_changed_bytes_and_nonordinary_or_incomplete_trees(tmp_path, corruption):
    raw = b"public pinned source\n"
    path = tmp_path / "frontend.txt"
    path.write_bytes(b"changed\n" if corruption == "bytes" else raw)
    object_id = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    mode = "120000" if corruption == "tree-mode" else "100644"
    kind = "commit" if corruption == "blob-kind" else "blob"
    listing = f"{mode} {kind} {object_id}\tfrontend.txt\0".encode()
    installer = SimpleNamespace(
        APP_REVISION=REVISION, APP_TREE=TREE, git_environment=lambda home: {},
        verify_checkout=lambda *args: None, git_command=lambda git: [git], safe_name=lambda name: name,
        run=lambda *args, **kwargs: listing,
    )
    with pytest.raises(AssertionError):
        _verify_source(installer, None, tmp_path, "unused-git", tmp_path)
