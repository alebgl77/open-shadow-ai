"""Execute the frozen release command offline; fixtures never use real curl or Docker."""
# ruff: noqa: E501 -- Keep the approved shell command byte-for-byte identical to the guides.
from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPOSITORY = Path(__file__).resolve().parents[1]
TOOLS = ("python3", "curl", "sha256sum", "mktemp", "stat", "rm", "timeout")
LINUX = pytest.mark.skipif(sys.platform != "linux", reason="Owned Linux Bash subprocess fixtures")
COMMAND = r'''env -i HOME="$HOME" PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C /bin/bash --noprofile --norc -c '
set -euo pipefail
umask 077
for tool in python3 curl sha256sum mktemp stat rm timeout; do command -v "$tool" >/dev/null || { printf "Missing prerequisite: %s\n" "$tool" >&2; exit 2; }; done
python3 -I -S -B -c "import os,sys; sys.exit(0 if sys.platform == \"linux\" and sys.version_info >= (3,12) and os.geteuid() != 0 else \"Linux, Python 3.12+, and a non-root account are required.\")"
tmp=$(mktemp /tmp/shadai-install.XXXXXXXXXX)
identity=""
cleanup() { if [ -n "$identity" ] && [ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp" 2>/dev/null)" = "$identity" ]; then rm -- "$tmp"; fi; }
trap cleanup EXIT
trap "exit 130" INT
trap "exit 143" TERM
identity=$(stat -c "%d:%i:%u" -- "$tmp")
(
    ulimit -f 2048
    exec timeout --kill-after=2s 65s curl -q --proto "=https" --proto-redir "=https" \
        --tlsv1.2 --location --fail --silent --show-error --max-time 60 --connect-timeout 10 \
        --max-redirs 5 --max-filesize 2097152 --proxy "" --output "$tmp" \
        "https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/install-community.py"
)
[ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp")" = "$identity" ] || exit 2
printf "%s  %s\n" "__INSTALLER_SHA256__" "$tmp" | sha256sum --check --status || { printf "Installer verification failed.\n" >&2; exit 2; }
python3 -I -S -B "$tmp" "$@"
' shadai-installer'''


def command(digest, mode="demo", lang="en", directory=None):
    arguments = [mode, "--lang", lang]
    if directory is not None:
        arguments += ["--directory", str(directory)]
    return COMMAND.replace("__INSTALLER_SHA256__", digest) + " " + shlex.join(arguments)


DISPATCH = r'''
import json
import os
import resource
import signal
import sys
import time
from pathlib import Path

root = Path(__ROOT__)
real_tools = __REAL_TOOLS__
name = Path(sys.argv[0]).name
arguments = sys.argv[1:]
settings = json.loads((root / "settings.json").read_text())
with (root / "events.jsonl").open("a") as stream:
    stream.write(json.dumps({"tool": name, "args": arguments, "env": dict(os.environ),
                             "limit": resource.getrlimit(resource.RLIMIT_FSIZE)[0]}) + "\n")
if name == "python3":
    if "-c" in arguments and settings.get("python_failure"):
        sys.exit(2)
    os.execv(real_tools[name], [real_tools[name], *arguments])
if name == "stat" and settings.get("stat_failure"):
    sys.exit(2)
if name == "curl":
    target = Path(arguments[arguments.index("--output") + 1])
    if settings.get("curl_failure"):
        sys.exit(22)
    if settings.get("timeout"):
        time.sleep(10)
    if settings.get("oversize"):
        with target.open("wb") as stream:
            stream.write(b"x" * (3 * 1024 * 1024))
        sys.exit(0)
    target.write_bytes((root / "payload.py").read_bytes())
    mutation = settings.get("download_mutation")
    if mutation:
        target.rename(root / "original-download")
        if mutation == "inode":
            target.write_bytes((root / "payload.py").read_bytes())
        elif mutation == "symlink":
            target.symlink_to(root / "sentinel")
        elif mutation == "fifo":
            os.mkfifo(target)
        elif mutation == "directory":
            target.mkdir()
    sys.exit(0)
os.execv(real_tools[name], [real_tools[name], *arguments])
'''

PAYLOAD = r'''
import json
import os
import resource
import signal
import sys
from pathlib import Path

root = Path(__ROOT__)
settings = json.loads((root / "settings.json").read_text())
(root / "receipt.json").write_text(json.dumps({"args": sys.argv[1:], "env": dict(os.environ),
    "limit": resource.getrlimit(resource.RLIMIT_FSIZE)[0], "flags": {
        "isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
        "dont_write_bytecode": sys.dont_write_bytecode}}))
if settings.get("large_output"):
    (root / "installer-output").write_bytes(b"x" * (3 * 1024 * 1024))
if settings.get("replace_after_execution"):
    temporary = Path(sys.argv[0])
    temporary.rename(root / "executed-original")
    temporary.write_text("replacement must survive")
if settings.get("cancel"):
    os.kill(os.getppid(), signal.SIGTERM)
sys.exit(settings.get("installer_status", 0))
'''


@pytest.fixture
def launcher(tmp_path):
    if sys.platform != "linux":
        pytest.skip("Owned Linux Bash subprocess fixtures")
    tmp_path.chmod(0o700)
    # curl is implemented entirely by DISPATCH; no installed curl is used.
    tools = {name: shutil.which(name) for name in TOOLS if name not in {"python3", "curl"}}
    assert all(tools.values()), tools
    tools["python3"] = sys.executable
    bins = tmp_path / "bin"
    bins.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    dispatcher = tmp_path / "dispatch.py"
    dispatcher.write_text("#!" + sys.executable + "\n" + DISPATCH.replace(
        "__ROOT__", repr(str(tmp_path))).replace("__REAL_TOOLS__", repr(tools)))
    dispatcher.chmod(0o700)
    for name in TOOLS:
        (bins / name).symlink_to(dispatcher)
    payload = PAYLOAD.replace("__ROOT__", repr(str(tmp_path))).encode()
    (tmp_path / "payload.py").write_bytes(payload)
    (tmp_path / "sentinel").write_text("retained")
    (tmp_path / "settings.json").write_text("{}")

    class Fixture:
        root = tmp_path
        digest = hashlib.sha256(payload).hexdigest()

        def events(self):
            path = tmp_path / "events.jsonl"
            return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

        def run(self, *, mode="demo", lang="en", directory=None, digest=None, settings=None,
                missing=None):
            (tmp_path / "settings.json").write_text(json.dumps(settings or {}))
            if missing:
                (bins / missing).unlink()
            rendered = command(digest or self.digest, mode, lang, directory)
            rendered = rendered.replace("PATH=/usr/local/bin:/usr/bin:/bin", "PATH=" + shlex.quote(str(bins)))
            rendered = rendered.replace("/tmp/shadai-install.XXXXXXXXXX",
                                        shlex.quote(str(downloads / "shadai-install.XXXXXXXXXX")))
            if settings and settings.get("timeout"):
                rendered = rendered.replace("--kill-after=2s 65s", "--kill-after=0.1s 0.2s")
            return subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-c", rendered], capture_output=True,
                env={"PATH": "/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C",
                     "HTTP_PROXY": "http://forbidden.invalid", "HTTPS_PROXY": "http://forbidden.invalid",
                     "PYTHONPATH": "/forbidden", "DOCKER_HOST": "tcp://forbidden.invalid",
                     "GIT_CONFIG_GLOBAL": "/forbidden", "PIP_INDEX_URL": "https://forbidden.invalid"},
                timeout=15, check=False)

        def assert_no_execution(self):
            assert not (tmp_path / "receipt.json").exists()
            assert not [event for event in self.events() if event["tool"] == "python3" and "-c" not in event["args"]]

        def assert_clean(self):
            assert not list(downloads.iterdir())
            assert (tmp_path / "sentinel").read_text() == "retained"

    return Fixture()


@LINUX
@pytest.mark.parametrize("mode,lang", [("demo", "en"), ("demo", "fr"),
                                      ("prepare-production", "en"), ("prepare-production", "fr")])
def test_verified_payload_receives_exact_arguments_clean_environment_and_isolation(launcher, mode, lang):
    directory = launcher.root / "new destination with spaces and ' quote"
    result = launcher.run(mode=mode, lang=lang, directory=directory, settings={"large_output": True})
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    receipt = json.loads((launcher.root / "receipt.json").read_text())
    assert receipt["args"] == [mode, "--lang", lang, "--directory", str(directory)]
    assert receipt["flags"] == {"isolated": 1, "no_site": 1, "dont_write_bytecode": 1}
    assert receipt["limit"] != 2097152
    assert (launcher.root / "installer-output").stat().st_size == 3 * 1024 * 1024
    for event in launcher.events():
        assert not {"HTTP_PROXY", "HTTPS_PROXY", "PYTHONPATH", "DOCKER_HOST", "GIT_CONFIG_GLOBAL",
                    "PIP_INDEX_URL"}.intersection(event["env"])
        assert event["env"]["LC_ALL"] == "C"
        assert event["env"]["HOME"] == str(launcher.root / "home")
    download = next(event for event in launcher.events() if event["tool"] == "curl")
    assert download["limit"] == 2097152
    assert download["args"] == [
        "-q", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "--location", "--fail",
        "--silent", "--show-error", "--max-time", "60", "--connect-timeout", "10", "--max-redirs", "5",
        "--max-filesize", "2097152", "--proxy", "", "--output", download["args"][-2],
        "https://github.com/alebgl77/open-shadow-ai/releases/download/"
        "community-linux-bc8103a934ad-preview.1/install-community.py"]
    watchdog = next(event for event in launcher.events() if event["tool"] == "timeout")
    assert watchdog["args"][:3] == ["--kill-after=2s", "65s", "curl"]
    assert watchdog["limit"] == 2097152
    assert next(event for event in launcher.events() if event["tool"] == "sha256sum")["args"] == [
        "--check", "--status"]
    launcher.assert_clean()


@LINUX
@pytest.mark.parametrize("failure", ["digest", "curl_failure", "timeout", "oversize"])
def test_failed_download_or_verification_never_executes_and_removes_only_owned_file(launcher, failure):
    result = launcher.run(digest="0" * 64 if failure == "digest" else None,
                          settings={failure: True} if failure != "digest" else {})
    assert result.returncode != 0
    launcher.assert_no_execution()
    launcher.assert_clean()
    removals = [event for event in launcher.events() if event["tool"] == "rm"]
    assert len(removals) == 1
    assert removals[0]["args"][0] == "--"
    assert len(removals[0]["args"]) == 2
    assert Path(removals[0]["args"][1]).parent == launcher.root / "downloads"


@LINUX
@pytest.mark.parametrize("missing", TOOLS)
def test_missing_prerequisite_fails_before_temp_or_network(launcher, missing):
    result = launcher.run(missing=missing)
    assert result.returncode == 2
    assert ("Missing prerequisite: " + missing).encode() in result.stderr
    assert not launcher.events()
    launcher.assert_clean()


@LINUX
def test_failed_python_precheck_fails_before_temp_or_network(launcher):
    result = launcher.run(settings={"python_failure": True})
    assert result.returncode == 2
    assert [event["tool"] for event in launcher.events()] == ["python3"]
    launcher.assert_no_execution()
    launcher.assert_clean()


@LINUX
@pytest.mark.parametrize("mutation", ["inode", "symlink", "fifo", "directory"])
def test_replaced_download_is_neither_executed_nor_removed(launcher, mutation):
    result = launcher.run(settings={"download_mutation": mutation})
    assert result.returncode == 2
    launcher.assert_no_execution()
    assert not [event for event in launcher.events() if event["tool"] in {"rm", "sha256sum"}]
    assert len(list((launcher.root / "downloads").iterdir())) == 1
    assert (launcher.root / "sentinel").read_text() == "retained"
    assert (launcher.root / "original-download").read_bytes() == (launcher.root / "payload.py").read_bytes()


@LINUX
def test_failed_initial_stat_preserves_unidentified_temp_and_never_downloads(launcher):
    result = launcher.run(settings={"stat_failure": True})
    assert result.returncode == 2
    assert [event["tool"] for event in launcher.events()] == ["python3", "mktemp", "stat"]
    launcher.assert_no_execution()
    assert len(list((launcher.root / "downloads").iterdir())) == 1
    assert (launcher.root / "sentinel").read_text() == "retained"


@LINUX
@pytest.mark.parametrize("settings,status", [({}, 0), ({"installer_status": 7}, 7), ({"cancel": True}, 143)])
def test_success_failure_and_cancellation_clean_the_same_owned_regular_file(launcher, settings, status):
    result = launcher.run(settings=settings)
    assert result.returncode == status, result.stderr.decode(errors="replace")
    assert (launcher.root / "receipt.json").exists()
    launcher.assert_clean()
    assert len([event for event in launcher.events() if event["tool"] == "rm"]) == 1


@LINUX
def test_replacement_after_execution_survives_cleanup(launcher):
    result = launcher.run(settings={"replace_after_execution": True})
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert (launcher.root / "receipt.json").exists()
    assert not [event for event in launcher.events() if event["tool"] == "rm"]
    remaining = list((launcher.root / "downloads").iterdir())
    assert len(remaining) == 1
    assert remaining[0].read_text() == "replacement must survive"


@pytest.mark.parametrize("name,lang", [("community-install.md", "en"), ("community-install.fr.md", "fr")])
def test_release_guides_embed_only_the_exact_frozen_commands_and_final_installer_hash(name, lang):
    text = (REPOSITORY / "docs" / name).read_text(encoding="utf-8")
    blocks = re.findall(r"```bash\n(.*?)\n```", text, re.DOTALL)
    digest = hashlib.sha256((REPOSITORY / "scripts/install-community.py").read_bytes()).hexdigest()
    assert blocks == [command(digest, "demo", lang), command(digest, "prepare-production", lang)]
    assert "__INSTALLER_SHA256__" not in text
    assert "/releases/latest/" not in text and "/blob/main/" not in text


@LINUX
@pytest.mark.parametrize("mode,lang", [("demo", "en"), ("prepare-production", "en"),
                                      ("demo", "fr"), ("prepare-production", "fr")])
def test_canonical_render_is_valid_bash(mode, lang):
    result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-n"],
                            input=command("a" * 64, mode, lang).encode(), capture_output=True,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=5, check=False)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
