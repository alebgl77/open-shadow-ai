"""Real context filtering on synthetic files; no repository private files are copied."""

import json
import os
import platform
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_PATTERNS = (
    "**/.git", "**/.Codex", "**/.codex", "**/.claude", "**/.tierdecay", "**/.agents", "**/.env*",
    "**/secrets", "**/SHADAI_DESIGN_PACKAGE.md", "**/shadai-agent.yaml", "**/*.pem", "**/*.key", "**/*.pfx", "**/*.p12",
)
PRIVATE_FILES = (
    ".env", ".env.production", ".git/config", ".Codex/state", ".codex/state", ".claude/state",
    ".tierdecay/state", ".agents/state", "secrets/token", "deploy/secrets/token", "SHADAI_DESIGN_PACKAGE.md",
    "shadai-agent.yaml", "private.pem", "private.key", "private.pfx", "private.p12",
)
FRONTEND_FILES = ("package.json", "package-lock.json", "src/main.tsx", "public/brand-mark.svg")


@pytest.mark.parametrize("name", [".dockerignore", "frontend/.dockerignore"])
def test_recursive_private_patterns_are_required_without_negations(name):
    lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
    assert tuple(lines[-len(PRIVATE_PATTERNS):]) == PRIVATE_PATTERNS
    assert not any(line.lstrip().startswith("!") for line in lines)


def public_inputs(frontend):
    manifest = json.loads((ROOT / "requirements/service-builds/manifest.json").read_bytes())
    canonical = {name for name in manifest["files"] if Path(name).parent.as_posix()
                 == "requirements/service-builds/busybox"}
    mirrors = {name for name in manifest["files"] if Path(name).parent.as_posix() == "frontend/maintenance/busybox"}
    assert len(canonical) == len(mirrors) == 8
    assert {Path(name).name for name in canonical} == {Path(name).name for name in mirrors}
    assert {"README.md", "inputs.lock"} <= {Path(name).name for name in canonical}
    gosu = {f"requirements/service-builds/gosu/{name}" for name in ("go.mod", "go.sum", "modules.txt")}
    assert gosu <= manifest["files"].keys()
    ordinary = {f"frontend/{name}" for name in FRONTEND_FILES}
    names = {name.removeprefix("frontend/") for name in mirrors | ordinary} if frontend else (
        canonical | mirrors | gosu | ordinary
    )
    assert all((ROOT / ("frontend" if frontend else "") / name).is_file() for name in names)
    return names


def native_unavailable(reason):
    if os.environ.get("GITHUB_ACTIONS") == "true" and platform.system() == "Linux":
        pytest.fail("Required Docker context privacy witness unavailable: " + reason)
    pytest.skip("Docker context privacy witness unavailable: " + reason)


@pytest.mark.parametrize("system,ci,required", [("Linux", "true", True), ("Linux", "false", False),
                                               ("Windows", "true", False)])
def test_native_privacy_coverage_is_required_on_github_actions_linux(monkeypatch, system, ci, required):
    monkeypatch.setattr(platform, "system", lambda: system)
    monkeypatch.setenv("GITHUB_ACTIONS", ci)
    with pytest.raises(pytest.fail.Exception if required else pytest.skip.Exception):
        native_unavailable("synthetic unavailable producer")


@pytest.fixture(scope="module")
def docker_producer():
    outputs = []
    for args in (["docker", "buildx", "version"], ["docker", "buildx", "inspect"]):
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired):
            native_unavailable("Docker buildx is inaccessible")
        if result.returncode or len(result.stdout) + len(result.stderr) > 65536:
            native_unavailable("Docker buildx is not ready")
        outputs.append(result.stdout)
    # Do not bootstrap a stopped builder: that could pull a builder image.
    statuses = re.findall(r"^\s*Status:\s*(\S+)", outputs[1], re.MULTILINE)
    versions = re.findall(r"^\s*BuildKit(?: version)?:\s*(\S+)", outputs[1], re.MULTILINE)
    if not statuses or any(status != "running" for status in statuses) or not versions:
        native_unavailable("an already running BuildKit producer is required")
    return outputs[0].strip() + "; BuildKit " + ", ".join(versions)


@pytest.mark.parametrize("frontend", [False, True], ids=["root", "frontend"])
def test_real_docker_context_excludes_private_files(tmp_path, docker_producer, record_testsuite_property, frontend):
    record_testsuite_property(
        "docker_context_privacy_producer_" + ("frontend" if frontend else "root"), docker_producer,
    )
    print("Synthetic Docker context privacy producer: " + docker_producer)
    public = public_inputs(frontend)
    private = {prefix + name for prefix in ("", "nested/") for name in PRIVATE_FILES}
    # The export is a sibling of the exclusively owned context, never part of it.
    with TemporaryDirectory(prefix="docker-context-", dir=tmp_path) as directory:
        owned = Path(directory).resolve()
        assert owned.parent == tmp_path.resolve()
        context, output = owned / "context", owned / "output"
        context.mkdir()
        for name in public | private:
            target = context / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"SYNTHETIC Docker context privacy fixture\n")
        ignore = ROOT / ("frontend/.dockerignore" if frontend else ".dockerignore")
        (context / ".dockerignore").write_bytes(ignore.read_bytes())
        (context / "Dockerfile").write_text("FROM scratch\nCOPY . /witness/\n", encoding="utf-8")
        result = subprocess.run(
            ["docker", "buildx", "build", "--network=none", "--no-cache", "--progress=plain",
             "--provenance=false", "--sbom=false", "--output", f"type=local,dest={output}", str(context)],
            capture_output=True, text=True, timeout=120, check=False,
        )
        assert len(result.stdout) + len(result.stderr) <= 65536
        assert result.returncode == 0, "Synthetic context witness failed: " + result.stderr[-4096:]
        witness = output / "witness"
        assert witness.is_dir()
        assert all(not (witness / name).exists() for name in private)
        for name in public:
            assert (witness / name).read_bytes() == b"SYNTHETIC Docker context privacy fixture\n", name
