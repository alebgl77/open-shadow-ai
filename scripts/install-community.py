#!/usr/bin/env python3
"""Install the pinned public community preview on a fresh Linux directory.

This standalone file uses only Python's standard library. Production preparation
is interactive and never activates the resulting kit. Existing installations
must use the manual upgrade guide.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import json
import os
import platform
import re
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

TAG = "community-linux-bc8103a934ad-preview.1"
APP_REVISION = "bc8103a934adb5c9ced4cfbc3dc03c2819390fc8"
APP_TREE = "6391fdf92a6e42b9e2f2af8b6c6a4c20f7aa5a27"
ARCHIVE = "shadai-linux-production-bc8103a934ad-draft.tar.gz"
ARCHIVE_SHA256 = "c9ed3d8dadcf10af2c2ea510eca81429b7838c87ed9e96b90375b30e444d5998"
PREFIX = "shadai-linux-production-bc8103a934ad-draft"
REPOSITORY = "https://github.com/alebgl77/open-shadow-ai.git"
ARCHIVE_URL = f"https://github.com/alebgl77/open-shadow-ai/releases/download/{TAG}/{ARCHIVE}"
GUIDE_URL = "https://github.com/alebgl77/open-shadow-ai/blob/" + APP_REVISION + "/docs/linux-production.md"
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
LABEL = "io.shadai.community.installation"
LEGACY_PROJECT = "shadai-community-demo"
MAX_COMPRESSED = 128 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024
MAX_FILE = 128 * 1024 * 1024
MAX_MEMBERS = 4096
MAX_OUTPUT = 2 * 1024 * 1024


class InstallError(Exception):
    """Stable primary status with bounded, non-sensitive cleanup facts."""

    def __init__(self, status, *, returncode=None, secondary=()):
        super().__init__(status)
        self.returncode = returncode
        self.secondary = tuple(secondary)


def fail(status):
    raise InstallError(status)


def add_secondary(error, facts):
    error.secondary = tuple(dict.fromkeys((*getattr(error, "secondary", ()), *facts)))


def environment(home):
    return {"PATH": SYSTEM_PATH, "LANG": "C.UTF-8", "HOME": str(home),
            "XDG_CONFIG_HOME": str(home), "XDG_CACHE_HOME": str(home),
            "COMPOSE_DISABLE_ENV_FILE": "true"}


def executable(name):
    path = shutil.which(name, path=SYSTEM_PATH)
    if path is None:
        fail(name + "_required")
    resolved = Path(path).resolve(strict=True)
    for candidate in (resolved, *resolved.parents):
        info = candidate.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            fail("unsafe_system_executable")
    return str(resolved)


def observe_exit(process):
    # WNOWAIT pins the leader PID until every owned-group signal has finished.
    result = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if result is None:
        return None
    if result.si_code == os.CLD_EXITED:
        return result.si_status
    if result.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
        return -result.si_status
    raise ChildProcessError


class CleanupCancellation:
    """Remember cancellation while the bounded owned-group teardown finishes."""

    def __init__(self):
        self.saved = []
        self.cancelled = False
        self.facts = []

    def record(self, signum, frame):
        self.cancelled = True

    def install(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            try:
                previous = signal.getsignal(signum)
                signal.signal(signum, self.record)
                self.saved.append((signum, previous))
            except (OSError, ValueError):
                self.facts.append("process_signal_guard_failed")
            except KeyboardInterrupt:
                self.cancelled = True
                self.facts.append("process_signal_guard_failed")

    def restore(self):
        for signum, previous in reversed(self.saved):
            try:
                signal.signal(signum, previous)
            except (OSError, ValueError):
                self.facts.append("process_signal_restore_failed")
            except KeyboardInterrupt:
                self.cancelled = True
                self.facts.append("process_signal_restore_failed")


def stop_process(process):
    """Signal only a retained child leader's group; reap exactly once, last."""
    facts = []
    try:
        terminal = observe_exit(process) is not None
    except ChildProcessError:
        return ("process_ownership_lost",)
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        facts.append("process_termination_failed")
    deadline = time.monotonic() + 3
    while not terminal and time.monotonic() < deadline:
        try:
            terminal = observe_exit(process) is not None
        except ChildProcessError:
            return (*facts, "process_ownership_lost")
        if not terminal:
            time.sleep(0.01)
    try:
        observe_exit(process)
    except ChildProcessError:
        return (*facts, "process_ownership_lost")
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        facts.append("process_termination_failed")
    # Never signal again after this call, even if reaping fails.
    try:
        process.wait(timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        facts.append("process_reap_failed")
    return tuple(dict.fromkeys(facts))


def run(arguments, *, env, cwd=None, timeout=120, tty=None, status="command_failed", stdout_fd=None):
    """Bound runtime/output without releasing the owned leader before teardown."""
    if stdout_fd is not None and (tty is not None or not isinstance(stdout_fd, int) or os.isatty(stdout_fd)):
        fail("invalid_stdout_descriptor")
    process = subprocess.Popen(arguments, cwd=cwd, env=env, stdin=tty or subprocess.DEVNULL,
                               stdout=stdout_fd if stdout_fd is not None else tty or subprocess.PIPE,
                               stderr=subprocess.PIPE if stdout_fd is not None else tty or subprocess.STDOUT,
                               start_new_session=True)
    pipe = process.stderr if stdout_fd is not None else process.stdout
    output = bytearray()
    deadline = time.monotonic() + timeout
    primary = None
    try:
        with selectors.DefaultSelector() as selector:
            if pipe is not None:
                selector.register(pipe, selectors.EVENT_READ)
            while True:
                try:
                    returncode = observe_exit(process)
                except ChildProcessError as exc:
                    raise InstallError("command_cleanup_required", secondary=("process_ownership_lost",)) from exc
                if returncode is not None and not selector.get_map():
                    break
                if time.monotonic() >= deadline:
                    fail("command_timeout")
                if not selector.get_map():
                    time.sleep(0.01)
                for key, _ in selector.select(0.05):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    else:
                        output.extend(chunk)
                        if len(output) > MAX_OUTPUT:
                            fail("command_output_limit")
        if returncode in (130, -signal.SIGINT):
            raise KeyboardInterrupt
        if returncode:
            raise InstallError(status, returncode=returncode)
    except BaseException as exc:
        primary = exc
    finally:
        cancellation = CleanupCancellation()
        cancellation.install()
        try:
            try:
                facts = stop_process(process)
            except KeyboardInterrupt:
                # If handler protection failed, ownership is retained for manual
                # recovery; do not retry an uncertain final reap or signal later.
                cancellation.cancelled = True
                facts = ("process_cleanup_interrupted", "process_reap_failed")
        finally:
            try:
                if pipe is not None:
                    pipe.close()
            except OSError:
                cancellation.facts.append("process_pipe_close_failed")
            except KeyboardInterrupt:
                cancellation.cancelled = True
                cancellation.facts.append("process_pipe_close_interrupted")
            finally:
                cancellation.restore()
        facts = (*facts, *cancellation.facts)
        if cancellation.cancelled:
            facts = (*facts, "process_cleanup_cancelled")
            if primary is None:
                primary = KeyboardInterrupt()
    if primary is not None:
        add_secondary(primary, facts)
        raise primary
    if facts:
        raise InstallError("command_cleanup_required", secondary=facts)
    return bytes(output)


def directory_info(info, *, private=False):
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()):
        fail("unsafe_directory")
    if private:
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            fail("unsafe_directory")
    elif info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX):
        fail("unsafe_directory")


def open_parent(path):
    """Walk every existing ancestor using no-follow directory descriptors."""
    if not path.is_absolute() or path.name in ("", ".", "..") or ".." in path.parts:
        fail("new_absolute_directory_required")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory_info(os.fstat(descriptor))
        for component in path.parent.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            directory_info(os.fstat(descriptor))
        try:
            os.stat(path.name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return descriptor
        fail("directory_already_exists")
    except BaseException:
        os.close(descriptor)
        raise


class Root:
    def __init__(self, path):
        self.path = path
        self.fd = None
        parent = open_parent(path)
        try:
            os.mkdir(path.name, 0o700, dir_fd=parent)
            self.fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            directory_info(os.fstat(self.fd), private=True)
            self.identity = os.fstat(self.fd)
        except BaseException:
            self.close()
            raise
        finally:
            os.close(parent)

    def check(self):
        # A renamed/replaced ancestor must not redirect a subsequent subprocess.
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for component in self.path.parts[1:]:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
                directory_info(os.fstat(descriptor))
            info = os.fstat(descriptor)
            if (info.st_dev, info.st_ino) != (self.identity.st_dev, self.identity.st_ino):
                fail("directory_identity_changed")
            directory_info(info, private=True)
        finally:
            os.close(descriptor)

    def parent(self, relative):
        safe_name(relative)
        descriptor = os.dup(self.fd)
        try:
            for component in relative.split("/")[:-1]:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
                directory_info(os.fstat(descriptor), private=True)
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    def mkdir(self, relative):
        parent = self.parent(relative)
        try:
            os.mkdir(relative.split("/")[-1], 0o700, dir_fd=parent)
        finally:
            os.close(parent)
        return self.path / relative

    def write(self, relative, raw, *, mode=0o600):
        parent = self.parent(relative)
        try:
            descriptor = os.open(relative.split("/")[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=parent)
            with os.fdopen(descriptor, "wb") as stream:
                # The private ancestor chain protects public source files. Their
                # read bits are needed by UID101 nginx through its exact bind.
                os.fchmod(stream.fileno(), mode)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(parent)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def safe_name(name):
    if (not isinstance(name, str) or not name or len(name) > 1024 or "\\" in name or ":" in name
            or any(ord(c) < 32 or ord(c) > 126 for c in name)
            or any(part in ("", ".", "..") for part in name.split("/"))):
        fail("unsafe_archive_path")
    return name


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5
    max_repeats = 5
    redirect_count = 0

    def redirect_request(self, request, fp, code, message, headers, newurl):
        self.redirect_count += 1
        if self.redirect_count > 5:
            fail("download_failed")
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
            fail("https_required")
        return super().redirect_request(request, fp, code, message, headers, newurl)


DOWNLOAD_TIMEOUT_SECONDS = 180.0
WORKER_SOURCE = r'''
import http.client
import os
import resource
import signal
import sys
import urllib.request
from urllib.parse import urlsplit

class Failure(Exception):
    def __init__(self, code): self.code = code

class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5
    max_repeats = 5
    redirect_count = 0
    def redirect_request(self, request, fp, code, message, headers, newurl):
        self.redirect_count += 1
        if self.redirect_count > 5: raise Failure(23)
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
            raise Failure(22)
        return super().redirect_request(request, fp, code, message, headers, newurl)

def main():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_BYTES, MAX_BYTES))
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), HTTPSRedirect())
    request = urllib.request.Request(URL, headers={"User-Agent": "ShadAI-community-preview/1"})
    with opener.open(request, timeout=15) as response:
        parsed = urlsplit(response.geturl())
        if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
            raise Failure(22)
        if response.status != 200: raise Failure(23)
        length = response.headers.get("Content-Length")
        if length is not None and (not length.isdecimal() or int(length) > MAX_BYTES): raise Failure(20)
        total = 0
        while True:
            chunk = response.read1(65536)
            if not chunk: break
            total += len(chunk)
            if total > MAX_BYTES: raise Failure(20)
            view = memoryview(chunk)
            while view:
                count = os.write(1, view)
                if count <= 0: raise Failure(23)
                view = view[count:]
        if length is not None and total != int(length): raise Failure(21)
try:
    main()
except Failure as error:
    sys.exit(error.code)
except BaseException:
    sys.exit(23)
'''


def download_worker_source():
    return "URL=" + repr(ARCHIVE_URL) + "\nMAX_BYTES=" + repr(MAX_COMPRESSED) + "\n" + WORKER_SOURCE


def same_private_file(root, name, identity):
    info = os.stat(name, dir_fd=root.fd, follow_symlinks=False)
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
            and (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino))


def download(root):
    root.check()
    descriptor = os.open("download.part", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=root.fd)
    identity = os.fstat(descriptor)
    try:
        try:
            run([sys.executable, "-I", "-S", "-B", "-c", download_worker_source()],
                env=environment(root.path), cwd=root.path, timeout=DOWNLOAD_TIMEOUT_SECONDS,
                stdout_fd=descriptor, status="download_failed")
        except InstallError as exc:
            code = exc.returncode
            status = "download_timeout" if str(exc) == "command_timeout" else {
                20: "download_size_limit", 21: "download_truncated", 22: "https_required",
                23: "download_failed", -signal.SIGXFSZ: "download_size_limit",
            }.get(code, "download_failed")
            raise InstallError(status, returncode=code, secondary=exc.secondary) from exc
        os.fsync(descriptor)
        if os.fstat(descriptor).st_size > MAX_COMPRESSED:
            fail("download_size_limit")
        os.lseek(descriptor, 0, os.SEEK_SET)
        with os.fdopen(os.dup(descriptor), "rb") as sealed:
            if hashlib.file_digest(sealed, "sha256").hexdigest() != ARCHIVE_SHA256:
                fail("archive_digest_mismatch")
        root.check()
        if not same_private_file(root, "download.part", identity):
            fail("download_identity_changed")
        os.link("download.part", "download.tar.gz", src_dir_fd=root.fd, dst_dir_fd=root.fd, follow_symlinks=False)
        os.unlink("download.part", dir_fd=root.fd)
        return root.path / "download.tar.gz"
    except BaseException as exc:
        uncertain = {"process_ownership_lost", "process_reap_failed"}.intersection(getattr(exc, "secondary", ()))
        try:
            if uncertain or not same_private_file(root, "download.part", identity):
                add_secondary(exc, ("download_partial_retained",))
            else:
                os.unlink("download.part", dir_fd=root.fd)
        except OSError:
            add_secondary(exc, ("download_partial_retained",))
        raise
    finally:
        os.close(descriptor)


def extract_reference(root, archive):
    """Inspect the entire verified archive before making any extracted path."""
    root.check()
    if archive.stat().st_size > MAX_COMPRESSED:
        fail("download_size_limit")
    with archive.open("rb") as sealed:
        if hashlib.file_digest(sealed, "sha256").hexdigest() != ARCHIVE_SHA256:
            fail("archive_digest_mismatch")
        sealed.seek(0)
        # Bound actual decompression, including PAX headers and padding, before
        # tarfile can allocate extended-header buffers. The release uses PAX.
        with tempfile.TemporaryFile(dir=root.path) as expanded:
            total = 0
            with gzip.GzipFile(fileobj=sealed, mode="rb") as compressed:
                while chunk := compressed.read(65536):
                    total += len(chunk)
                    if total > MAX_EXPANDED:
                        fail("archive_size_limit")
                    expanded.write(chunk)
            expanded.seek(0)
            return _extract_tar(root, expanded)


def _extract_tar(root, expanded):
    with tarfile.open(fileobj=expanded, mode="r:") as source:
        members, seen, total = [], {}, 0
        for member in source:
            name = safe_name(member.name)
            if name != PREFIX and not name.startswith(PREFIX + "/"):
                fail("archive_prefix_mismatch")
            if (name in seen or member.mode & 0o7000
                    or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)):
                fail("unsafe_archive_member")
            if member.size < 0 or member.size > MAX_FILE or (member.isdir() and member.size):
                fail("archive_size_limit")
            seen[name] = member.isdir()
            members.append(member)
            total += member.size
            if len(members) > MAX_MEMBERS or total > MAX_EXPANDED:
                fail("archive_size_limit")
        if not seen.get(PREFIX):
            fail("archive_prefix_mismatch")
        for name in seen:
            parts = name.split("/")
            if any(not seen.get("/".join(parts[:i])) for i in range(1, len(parts))):
                fail("unsafe_archive_parent")
        root.mkdir("reference")
        for member in sorted(members, key=lambda x: (x.name.count("/"), x.name)):
            relative = "reference/" + member.name
            if member.isdir():
                root.mkdir(relative)
            else:
                stream = source.extractfile(member)
                if stream is None:
                    fail("archive_truncated")
                raw = stream.read(member.size + 1)
                if len(raw) != member.size:
                    fail("archive_truncated")
                root.write(relative, raw, mode=0o600 | (member.mode & 0o155))
    reference = root.path / "reference" / PREFIX
    validate_manifest(reference, configured=False)
    return reference

def parse_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                fail("invalid_json")
            result[key] = value
        return result
    if len(raw) > MAX_OUTPUT:
        fail("invalid_json")
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: fail("invalid_json"))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InstallError("invalid_json") from exc


def validate_manifest(path, *, configured):
    manifest = parse_json((path / "manifest.json").read_bytes())
    if (not isinstance(manifest, dict) or manifest.get("version") != 1
            or manifest.get("configured") is not configured
            or manifest.get("source_revision") != APP_REVISION or manifest.get("source_tree") != APP_TREE
            or not isinstance(manifest.get("files"), dict) or not manifest["files"]):
        fail("invalid_kit_manifest")
    files = manifest["files"]
    actual = set()
    for directory, directories, names in os.walk(path, followlinks=False):
        for name in directories + names:
            candidate = Path(directory) / name
            info = candidate.lstat()
            if (not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                    or info.st_nlink > 1 and stat.S_ISREG(info.st_mode)):
                fail("unsafe_kit_entry")
        for name in names:
            relative = (Path(directory) / name).relative_to(path).as_posix()
            if relative != "manifest.json":
                actual.add(relative)
    if actual != set(files):
        fail("kit_integrity_failed")
    for relative, expected in files.items():
        safe_name(relative)
        if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
            fail("invalid_kit_manifest")
        with (path / relative).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                fail("kit_integrity_failed")
    for relative in ("secrets", "certificates"):
        private = path / relative
        if not private.is_dir() or any(p.is_file() for p in private.rglob("*")):
            fail("kit_private_inputs_present")
    if not configured:
        config = manifest.get("config", {})
        if (not isinstance(config, dict) or config.get("deployment_id") != "shadai-draft"
                or config.get("public_host") != "console.example.invalid"
                or config.get("netskope_origin") != "https://tenant.example.invalid"):
            fail("invalid_draft")
    return manifest


def git_environment(home):
    return {**environment(home), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false",
            "GIT_ALLOW_PROTOCOL": "https", "GIT_PROTOCOL_FROM_USER": "0",
            "GIT_SSL_NO_VERIFY": "false", "GCM_INTERACTIVE": "never"}


def git_command(git):
    return [git, "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null",
            "-c", "http.sslVerify=true", "-c", "http.followRedirects=false", "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always", "-c", "core.autocrlf=false"]


def verify_checkout(root, git, checkout, env):
    root.check()
    command = git_command(git)
    def query(*args):
        return run([*command, "-C", str(checkout), *args], env=env, status="checkout_verification_failed")
    if query("rev-parse", "HEAD").strip().decode("ascii") != APP_REVISION:
        fail("checkout_revision_mismatch")
    if query("rev-parse", "HEAD^{tree}").strip().decode("ascii") != APP_TREE:
        fail("checkout_tree_mismatch")
    if query("status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching"):
        fail("checkout_not_clean")
    records = query("ls-tree", "-rz", "--full-tree", "HEAD").split(b"\0")
    for record in filter(None, records):
        metadata, raw_name = record.split(b"\t", 1)
        mode, kind, _ = metadata.split()
        name = safe_name(raw_name.decode("ascii"))
        info = (checkout / name).lstat()
        if (mode not in (b"100644", b"100755") or kind != b"blob"
                or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
            fail("unsafe_checkout_entry")
    # No symlink/special directory can hide an injection from Git's status.
    for directory, directories, names in os.walk(checkout, followlinks=False):
        for name in directories + names:
            info = (Path(directory) / name).lstat()
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                fail("unsafe_checkout_entry")


def prepare_production(root, git, tty, lang):
    home = root.mkdir("private-home")
    env = git_environment(home)
    checkout = root.mkdir("checkout")
    templates = root.mkdir("empty-templates")
    command = git_command(git)
    run([*command, "init", "--template=" + str(templates), str(checkout)], env=env, status="git_init_failed")
    run([*command, "-C", str(checkout), "fetch", "--no-tags", "--depth=1", REPOSITORY, APP_REVISION],
        env=env, timeout=180, status="git_fetch_failed")
    run([*command, "-C", str(checkout), "checkout", "--detach", APP_REVISION], env=env, status="git_checkout_failed")
    verify_checkout(root, git, checkout, env)
    venv = root.path / "venv"
    run([sys.executable, "-I", "-B", "-m", "venv", str(venv)], env=environment(home), status="venv_failed")
    python = str(venv / "bin/python")
    pip_env = {**environment(home), "PIP_CONFIG_FILE": os.devnull, "PIP_NO_INPUT": "1",
               "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONNOUSERSITE": "1"}
    root.check()
    run([python, "-I", "-B", "-m", "pip", "--isolated", "install", "--index-url", "https://pypi.org/simple",
         "--require-hashes", "--no-deps", "--only-binary=:all:", "--no-cache-dir", "--no-input",
         "--disable-pip-version-check", "-r", str(checkout / "requirements/community.lock")],
        env=pip_env, timeout=300, status="dependencies_failed")
    verify_checkout(root, git, checkout, env)
    production = root.path / "production"
    if production.exists() or production.is_symlink():
        fail("production_already_exists")
    run([python, "-I", "-B", str(checkout / "scripts/community-setup.py"), "--source-tree", str(checkout),
         "--output", str(production), "--lang", lang], env=env, tty=tty, timeout=3600, status="wizard_failed")
    root.check()
    validate_manifest(production, configured=True)
    return production


def port_available():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(("127.0.0.1", 8080))
        except OSError as exc:
            raise InstallError("demo_port_busy") from exc


class Docker:
    def __init__(self, executable_path, config, project):
        self.executable = executable_path
        self.config = config
        self.project = project
        self.env = environment(config)

    def call(self, *args, timeout=120):
        return run([self.executable, "--host", "unix:///var/run/docker.sock", "--config", str(self.config), *args],
                   env=self.env, cwd=self.config, timeout=timeout, status="docker_failed")

    def inspect(self, kind, identifier):
        if not re.fullmatch("[0-9a-f]{64}", identifier):
            fail("invalid_docker_identity")
        records = parse_json(self.call(kind, "inspect", identifier))
        if not isinstance(records, list) or len(records) != 1 or records[0].get("Id") != identifier:
            fail("invalid_docker_identity")
        return records[0]

    def owned(self, kind, identifier, installation):
        detail = self.inspect(kind, identifier)
        labels = detail.get("Config", {}).get("Labels", {}) if kind == "container" else detail.get("Labels", {})
        if labels.get(LABEL) != installation or labels.get("com.docker.compose.project") != self.project:
            fail("docker_ownership_mismatch")
        return detail

    def identifiers(self, kind, *filters):
        args = ["ps", "--all", "--quiet", "--no-trunc"] if kind == "container" else [kind, "ls", "--quiet"]
        if kind == "network":
            args.append("--no-trunc")
        for item in filters:
            args.extend(("--filter", item))
        return self.call(*args).decode("ascii").split()

    def refuse_existing(self):
        for project in (LEGACY_PROJECT, self.project):
            for kind in ("container", "network", "volume"):
                for criterion in ("label=com.docker.compose.project=" + project, "name=" + project):
                    if self.identifiers(kind, criterion):
                        fail("demo_resources_exist")

    def cleanup(self, installation, known_containers=(), known_networks=()):
        report = cleanup_report()
        self.cleanup_state = report
        retain_known(report, known_containers, known_networks)
        for kind, plural, known in (("container", "containers", known_containers),
                                    ("network", "networks", known_networks)):
            candidates = []
            for identifier in known:
                if re.fullmatch("[0-9a-f]{64}", identifier):
                    candidates.append(identifier)
                else:
                    report["errors"].append({"operation": "known_" + plural, "status": "invalid_docker_identity"})
            try:
                candidates.extend(self.identifiers(kind, "label=" + LABEL + "=" + installation))
            except (InstallError, OSError, ValueError):
                report["errors"].append({"operation": "discover_" + plural, "status": "discovery_failed"})
            # Retain all returned full identities if verification is interrupted.
            retain_known(report, candidates if kind == "container" else (), candidates if kind == "network" else ())
            for identifier in dict.fromkeys(candidates):
                if not re.fullmatch("[0-9a-f]{64}", identifier):
                    report["errors"].append({"operation": "discover_" + plural, "status": "invalid_docker_identity"})
                    continue
                if identifier not in report["discovered"][plural]:
                    report["discovered"][plural].append(identifier)
                if identifier not in report["retained"][plural]:
                    report["retained"][plural].append(identifier)
                try:
                    self.owned(kind, identifier, installation)
                    report["owned"][plural].append(identifier)
                    # No other daemon operation intervenes before this final check.
                    self.owned(kind, identifier, installation)
                except (InstallError, OSError, ValueError, TypeError, KeyError):
                    report["errors"].append({"operation": "verify_" + kind, "status": "ownership_verification_failed"})
                    continue
                try:
                    args = (("container", "rm", "--force", identifier) if kind == "container"
                            else ("network", "rm", identifier))
                    self.call(*args)
                    report["removed"][plural].append(identifier)
                    report["retained"][plural].remove(identifier)
                except (InstallError, OSError, ValueError):
                    report["errors"].append({"operation": "remove_" + kind, "status": "removal_failed"})
        report["required"] = bool(report["errors"] or any(report["retained"].values()))
        return report


def cleanup_report():
    return {"required": False, "discovered": {"containers": [], "networks": []},
            "owned": {"containers": [], "networks": []}, "removed": {"containers": [], "networks": []},
            "retained": {"containers": [], "networks": []}, "errors": []}


def retain_known(report, containers, networks):
    for plural, identifiers in (("containers", containers), ("networks", networks)):
        for identifier in identifiers:
            if not isinstance(identifier, str) or not re.fullmatch("[0-9a-f]{64}", identifier):
                continue
            if identifier not in report["discovered"][plural]:
                report["discovered"][plural].append(identifier)
            if identifier not in report["removed"][plural] and identifier not in report["retained"][plural]:
                report["retained"][plural].append(identifier)


def publish_receipt(root, receipt):
    raw = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode("utf-8")
    root.write("receipt.pending.json", raw)
    root.check()
    identity = os.stat("receipt.pending.json", dir_fd=root.fd, follow_symlinks=False)
    if not same_private_file(root, "receipt.pending.json", identity):
        fail("receipt_identity_changed")
    os.link("receipt.pending.json", "receipt.json", src_dir_fd=root.fd, dst_dir_fd=root.fd, follow_symlinks=False)
    os.unlink("receipt.pending.json", dir_fd=root.fd)


def fallback_receipt(installation, project, report):
    print("receipt_write_failed=true", file=sys.stderr)
    print("cleanup_required=" + str(report["required"]).lower(), file=sys.stderr)
    print("installation_id=" + installation + "\nproject=" + project, file=sys.stderr)
    for error in report["errors"]:
        print("cleanup_error=" + error["operation"] + ":" + error["status"], file=sys.stderr)
    for plural in ("containers", "networks"):
        for identifier in report["retained"][plural]:
            print("retained_" + plural + "=" + identifier, file=sys.stderr)


def check_demo_http():
    for path, expected in (("/healthz", 200), ("/api", 404), ("/api/health", 404), ("/", 200)):
        connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=3)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            csp = response.getheader("Content-Security-Policy", "")
            directives = {x.strip() for x in csp.split(";")}
            if response.status != expected or any(directive not in directives for directive in (
                    "connect-src 'none'", "script-src 'self'", "frame-ancestors 'none'")):
                fail("demo_http_verification_failed")
            if len(response.read(1024 * 1024 + 1)) > 1024 * 1024:
                fail("demo_http_verification_failed")
        finally:
            connection.close()


def start_demo(root, reference, docker_path, installation):
    config = root.mkdir("docker-config")
    project = LEGACY_PROJECT + "-" + installation
    docker = Docker(docker_path, config, project)
    state, container_id, networks = "failed", None, []
    primary = None
    try:
        root.check()
        docker.refuse_existing()
        port_available()
        # The sealed source uses its named demo network; the default network is
        # labelled too so any future Compose-created default remains attributable.
        override = {"services": {"frontend": {"labels": {LABEL: installation}}},
                    "networks": {"demo": {"labels": {LABEL: installation}},
                                 "default": {"labels": {LABEL: installation}}}}
        root.write("compose.override.json", json.dumps(override).encode("ascii"))
        empty_env = root.path / "empty.env"
        root.write("empty.env", b"")
        compose = ["compose", "--project-name", project, "--project-directory", str(reference / "source"),
                   "--env-file", str(empty_env), "-f", str(reference / "source/docker-compose.demo.yml"),
                   "-f", str(root.path / "compose.override.json")]
        root.check()
        docker.refuse_existing()
        port_available()
        validate_manifest(reference, configured=False)
        docker.call(*compose, "up", "--detach", "--build", "--wait", "--wait-timeout", "120", "frontend", timeout=600)
        identifiers = docker.identifiers("container", "label=com.docker.compose.project=" + project)
        if len(identifiers) != 1:
            fail("demo_container_count")
        container_id = identifiers[0]
        detail = docker.owned("container", container_id, installation)
        expected_ports = {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}
        if (detail.get("NetworkSettings", {}).get("Ports") != expected_ports
                or detail.get("State", {}).get("Health", {}).get("Status") != "healthy"):
            fail("demo_container_verification_failed")
        networks = docker.identifiers("network", "label=com.docker.compose.project=" + project)
        if not networks:
            fail("demo_network_missing")
        for identifier in networks:
            docker.owned("network", identifier, installation)
        check_demo_http()
        state = "running"
    except BaseException as exc:
        primary = exc
        state = "cancelled" if isinstance(exc, KeyboardInterrupt) else "failed"
    report = cleanup_report()
    def cleanup():
        nonlocal primary, state
        try:
            return docker.cleanup(installation, known_containers=(container_id,) if container_id else (),
                                  known_networks=networks)
        except KeyboardInterrupt as exc:
            failed = getattr(docker, "cleanup_state", None) or cleanup_report()
            failed["required"] = True
            failed["errors"].append({"operation": "cleanup", "status": "cleanup_interrupted"})
            retain_known(failed, (container_id,) if container_id else (), networks)
            if primary is None:
                primary = exc
                state = "cancelled"
            else:
                add_secondary(primary, ("cleanup_interrupted",))
            print("cleanup_interrupted=true", file=sys.stderr)
            return failed
        except (InstallError, OSError, ValueError):
            failed = cleanup_report()
            failed["required"] = True
            failed["errors"].append({"operation": "cleanup", "status": "cleanup_failed"})
            retain_known(failed, (container_id,) if container_id else (), networks)
            return failed
    if primary is not None:
        report = cleanup()
    receipt = {"version": 1, "root": str(root.path), "root_device": root.identity.st_dev,
               "root_inode": root.identity.st_ino, "installation_id": installation, "project": project,
               "container_id": container_id, "network_ids": networks, "state": state, "cleanup": report}
    try:
        publish_receipt(root, receipt)
    except KeyboardInterrupt as exc:
        if primary is None:
            primary = exc
            state = "cancelled"
            report = cleanup()
        else:
            add_secondary(primary, ("receipt_interrupted",))
        print("receipt_interrupted=true", file=sys.stderr)
        fallback_receipt(installation, project, report)
    except (OSError, InstallError, ValueError):
        if primary is None:
            primary = InstallError("receipt_failed")
            report = cleanup()
        fallback_receipt(installation, project, report)
    if report["required"]:
        print("cleanup_required=true", file=sys.stderr)
    if primary is not None:
        raise primary
    return container_id, networks


def preflight(args, path, installation):
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64", "aarch64", "arm64"):
        fail("linux_amd64_or_arm64_required")
    if sys.version_info < (3, 12):  # noqa: UP036 - standalone bootstrap checks its own interpreter
        fail("python_312_required")
    if os.geteuid() == 0:
        fail("nonroot_required")
    parent = open_parent(path)
    os.close(parent)
    if args.mode == "prepare-production":
        # Controlling terminal acquired before Git probes, persistent files or network.
        try:
            tty = open("/dev/tty", "r+b", buffering=0)
            if not os.isatty(tty.fileno()):
                tty.close()
                fail("interactive_terminal_required")
        except OSError as exc:
            raise InstallError("interactive_terminal_required") from exc
        try:
            git = executable("git")
            with tempfile.TemporaryDirectory(prefix="shadai-prerequisite-") as temporary:
                env = git_environment(Path(temporary))
                version = run([*git_command(git), "--version"], env=env)
                match = re.fullmatch(rb"git version (\d+)\.(\d+)(?:\.[^\s]+)?\s*", version)
                if match is None or tuple(map(int, match.groups())) < (2, 45):
                    fail("git_245_required")
                run([sys.executable, "-I", "-B", "-c", "import venv, ensurepip"], env=environment(temporary),
                    status="venv_ensurepip_required")
            return git, tty
        except BaseException:
            tty.close()
            raise
    docker = executable("docker")
    executable("env")
    info = os.stat("/var/run/docker.sock", follow_symlinks=False)
    if not stat.S_ISSOCK(info.st_mode):
        fail("local_docker_socket_required")
    port_available()
    with tempfile.TemporaryDirectory(prefix="shadai-docker-prerequisite-") as temporary:
        os.chmod(temporary, 0o700)
        client = Docker(docker, Path(temporary), LEGACY_PROJECT + "-" + installation)
        client.call("version", "--format", "{{.Server.Version}}")
        client.call("compose", "version")
        client.refuse_existing()
    return docker, None


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("mode", nargs="?", choices=("demo", "prepare-production"))
    result.add_argument("--lang", choices=("en", "fr"), default="en")
    result.add_argument("--directory", type=Path, help="New absolute directory under an existing safe parent")
    return result


def emit_secondary(error):
    for fact in getattr(error, "secondary", ()):
        print("secondary=" + fact, file=sys.stderr)
    if getattr(error, "secondary", ()):
        print("cleanup_required=true", file=sys.stderr)


def main(argv=None):
    arguments = parser()
    args = arguments.parse_args(argv)
    if args.mode is None:
        arguments.print_help()
        return 0
    root, tty = None, None
    previous_umask = None
    try:
        path = args.directory if args.directory is not None else Path.home() / (
            "shadai-community-demo" if args.mode == "demo" else "shadai-community-production")
        installation = secrets.token_hex(16)
        tool, tty = preflight(args, path, installation)
        previous_umask = os.umask(0o077)
        root = Root(path)
        reference = extract_reference(root, download(root))
        if args.mode == "prepare-production":
            production = prepare_production(root, tool, tty, args.lang)
            print("status=prepared\nkit=" + str(production) + "\nactivation_guide=" + GUIDE_URL)
        else:
            container, networks = start_demo(root, reference, tool, installation)
            docker_env = environment(root.path / "docker-config")
            base = [executable("env"), "-i", *[key + "=" + value for key, value in docker_env.items()],
                    tool, "--host", "unix:///var/run/docker.sock", "--config", str(root.path / "docker-config")]
            print("status=running\nurl=http://127.0.0.1:8080\ncontainer_id=" + container)
            print("Stop/remove: " + shlex.join([*base, "container", "rm", "--force", container]))
            for network in networks:
                print("Remove network after container: " + shlex.join([*base, "network", "rm", network]))
        return 0
    except KeyboardInterrupt as exc:
        emit_secondary(exc)
        print("status=cancelled", file=sys.stderr)
        return 130
    except InstallError as exc:
        emit_secondary(exc)
        print("status=" + str(exc), file=sys.stderr)
        return 2
    except (OSError, ValueError, tarfile.TarError, EOFError, http.client.HTTPException):
        print("status=operation_failed", file=sys.stderr)
        return 2
    finally:
        if tty is not None:
            tty.close()
        if root is not None:
            root.close()
        if previous_umask is not None:
            os.umask(previous_umask)


if __name__ == "__main__":
    def cancelled(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, cancelled)
    raise SystemExit(main())
