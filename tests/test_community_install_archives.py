"""Hermetic archive and transport acceptance; no release download or activation."""
from __future__ import annotations

import base64
import gzip
import hashlib
import http.client
import io
import json
import os
import runpy
import socket
import stat
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

import pytest

POSIX = pytest.mark.skipif(os.name != "posix", reason="POSIX no-follow directory descriptor proof")
LINUX = pytest.mark.skipif(sys.platform != "linux", reason="Linux owned worker process supervision")
PAYLOAD = b"offline community source fixture\n"


def forbidden(*_args, **_kwargs):
    raise AssertionError("Forbidden network or premature tar inspection")


def entry(name, raw=b"", *, kind=tarfile.REGTYPE, mode=0o600, linkname="", pax=None):
    info = tarfile.TarInfo(name)
    info.type, info.mode, info.linkname = kind, mode, linkname
    info.size = len(raw)
    if pax is not None:
        info.pax_headers = pax
    return info, raw


def archive_bytes(entries, archive_format=tarfile.GNU_FORMAT):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=archive_format) as archive:
        for info, raw in entries:
            archive.addfile(info, io.BytesIO(raw))
    return gzip.compress(buffer.getvalue(), mtime=0)


@pytest.fixture
def installer(monkeypatch):
    namespace = runpy.run_path(str(Path(__file__).parents[1] / "scripts/install-community.py"),
                               run_name="community_install")
    # run_path returns a copy; patch the actual function globals, never an adapter.
    implementation = namespace["extract_reference"].__globals__
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    return implementation


@pytest.fixture
def root(installer, tmp_path):
    tmp_path.chmod(0o700)
    owned = installer["Root"](tmp_path / "installation")
    try:
        yield owned
    finally:
        owned.close()


@pytest.fixture
def valid_entries(installer):
    prefix = installer["PREFIX"]
    manifest = {
        "version": 1, "configured": False,
        "source_revision": installer["APP_REVISION"], "source_tree": installer["APP_TREE"],
        "files": {"source/data.txt": hashlib.sha256(PAYLOAD).hexdigest()},
        "config": {"deployment_id": "shadai-draft", "public_host": "console.example.invalid",
                   "netskope_origin": "https://tenant.example.invalid"},
    }
    return [*(entry(name, kind=tarfile.DIRTYPE, mode=0o700) for name in (
                prefix, prefix + "/source", prefix + "/secrets", prefix + "/certificates")),
            entry(prefix + "/source/data.txt", PAYLOAD),
            entry(prefix + "/manifest.json", json.dumps(manifest, sort_keys=True).encode("ascii"))]


@pytest.fixture
def archive_factory(installer, monkeypatch, tmp_path):
    def create(entries=None, *, raw=None, archive_format=tarfile.GNU_FORMAT, expected_digest=None):
        body = archive_bytes(entries, archive_format) if raw is None else raw
        path = tmp_path / "synthetic.tar.gz"
        path.write_bytes(body)
        digest = hashlib.sha256(body).hexdigest() if expected_digest is None else expected_digest
        monkeypatch.setitem(installer, "ARCHIVE_SHA256", digest)
        return path
    return create


@pytest.fixture
def limits(installer, monkeypatch):
    def configure(**values):
        assert set(values) <= {"MAX_COMPRESSED", "MAX_EXPANDED", "MAX_FILE", "MAX_MEMBERS"}
        for name, value in values.items():
            monkeypatch.setitem(installer, name, value)
    return configure


@pytest.fixture
def umask_extraction(installer, tmp_path):
    def extract(archive):
        tmp_path.chmod(0o700)
        destination = tmp_path / "umask-installation"
        script = """\
import os
import runpy
import socket
import sys
from pathlib import Path

def forbidden(*args, **kwargs):
    raise AssertionError("Forbidden network")

socket.getaddrinfo = forbidden
socket.create_connection = forbidden
namespace = runpy.run_path(sys.argv[1], run_name="community_install")
implementation = namespace["extract_reference"].__globals__
implementation["ARCHIVE_SHA256"] = sys.argv[4]
os.umask(0o077)
root = implementation["Root"](Path(sys.argv[2]))
try:
    implementation["extract_reference"](root, Path(sys.argv[3]))
    root.write("receipt.json", b'{"fixture":true}\\n')
finally:
    root.close()
"""
        completed = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script,
             str(Path(__file__).parents[1] / "scripts/install-community.py"), str(destination), str(archive),
             installer["ARCHIVE_SHA256"]],
            env=installer["environment"](tmp_path), capture_output=True, timeout=15, check=False)
        assert completed.returncode == 0, completed.stderr.decode("utf-8", errors="replace")
        return destination
    return extract


def assert_unextracted(root):
    assert not (root.path / "reference").exists()
    assert not (root.path / "reference").is_symlink()
    assert not [path for path in root.path.rglob("*") if path.is_file() and path.name != "download.tar.gz"]
    assert stat.S_IMODE(root.path.stat().st_mode) == 0o700


@pytest.mark.parametrize("name", ["", "/absolute", "../escape", "a/../b", "a/./b", "a//b", "a/",
                                   "a\\b", "C:escape", "a\nb", "a\x7fb", "caf\u00e9", "a" * 1025])
def test_invalid_names_fail_before_filesystem_operations(installer, name):
    with pytest.raises(installer["InstallError"], match="^unsafe_archive_path$"):
        installer["safe_name"](name)


@pytest.mark.parametrize("destination", ["http://release.example.invalid/archive", "ftp://release.example.invalid/a",
                                          "https://user:password@release.example.invalid/a"])
def test_redirect_refuses_http_downgrade_and_credentials(installer, destination):
    redirect = installer["HTTPSRedirect"]()
    request = urllib.request.Request("https://release.example.invalid/archive")
    with pytest.raises(installer["InstallError"], match="^https_required$"):
        redirect.redirect_request(request, None, 302, "Found", {}, destination)


@POSIX
@pytest.mark.parametrize("archive_format", [tarfile.GNU_FORMAT, tarfile.PAX_FORMAT], ids=["gnu", "pax"])
def test_valid_synthetic_archive_is_manifest_verified_and_private(
        installer, root, valid_entries, archive_factory, archive_format):
    archive = archive_factory(valid_entries, archive_format=archive_format)
    reference = installer["extract_reference"](root, archive)
    assert reference == root.path / "reference" / installer["PREFIX"]
    assert (reference / "source/data.txt").read_bytes() == PAYLOAD
    assert installer["validate_manifest"](reference, configured=False)["files"] == {
        "source/data.txt": hashlib.sha256(PAYLOAD).hexdigest()}
    assert {path.relative_to(reference).as_posix() for path in reference.rglob("*") if path.is_file()} == {
        "source/data.txt", "manifest.json"}
    for path in (root.path, *root.path.rglob("*")):
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)


@POSIX
@pytest.mark.parametrize("name,source_mode,expected_mode", [
    ("nginx.conf", 0o644, 0o644), ("private-input.txt", 0o600, 0o600),
    ("prepare.sh", 0o755, 0o755), ("writeable.sh", 0o777, 0o755), ("writeable.conf", 0o666, 0o644),
])
def test_extraction_preserves_read_and_execute_bits_under_private_umask(
        installer, valid_entries, archive_factory, umask_extraction, name, source_mode, expected_mode):
    relative = "source/" + name
    manifest = json.loads(valid_entries[-1][1])
    manifest["files"] = {relative: hashlib.sha256(PAYLOAD).hexdigest()}
    valid_entries[-2] = entry(installer["PREFIX"] + "/" + relative, PAYLOAD, mode=source_mode)
    valid_entries[-1] = entry(installer["PREFIX"] + "/manifest.json", json.dumps(manifest).encode("ascii"))
    archive = archive_factory(valid_entries)
    destination = umask_extraction(archive)
    reference = destination / "reference" / installer["PREFIX"]
    extracted = reference / relative
    assert extracted.read_bytes() == PAYLOAD
    assert stat.S_IMODE(extracted.stat().st_mode) == expected_mode
    receipt = destination / "receipt.json"
    assert receipt.read_bytes() == b'{"fixture":true}\n'
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o600
    assert stat.S_IMODE((reference / "manifest.json").stat().st_mode) == 0o600
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o700 for path in (
        destination, *(path for path in destination.rglob("*") if path.is_dir())))


@POSIX
def test_digest_is_rechecked_before_any_tar_inspection(installer, root, valid_entries, archive_factory, monkeypatch):
    archive = archive_factory(valid_entries, expected_digest="0" * 64)
    monkeypatch.setattr(tarfile, "open", forbidden)
    with pytest.raises(installer["InstallError"], match="^archive_digest_mismatch$"):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)


@POSIX
@pytest.mark.parametrize("suffix", ["../escape", "source/../../escape", "/absolute", "source\\escape",
                                     "source//data.txt", "source/./data.txt", ""])
def test_digest_valid_unsafe_paths_never_extract(
        installer, root, valid_entries, archive_factory, tmp_path, suffix):
    sentinel = tmp_path / "escape"
    sentinel.write_bytes(b"outside sentinel")
    name = suffix if suffix.startswith("/") or not suffix else installer["PREFIX"] + "/" + suffix
    archive = archive_factory([*valid_entries, entry(name, b"untrusted")])
    with pytest.raises(installer["InstallError"], match="^unsafe_archive_path$"):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)
    assert sentinel.read_bytes() == b"outside sentinel"
    assert {path.name for path in tmp_path.iterdir()} == {"installation", "synthetic.tar.gz", "escape"}


@POSIX
@pytest.mark.parametrize("normalized", [False, True], ids=["duplicate-file", "normalized-directory"])
def test_duplicate_member_names_never_extract(installer, root, valid_entries, archive_factory, normalized):
    duplicate = (entry(installer["PREFIX"] + "/", kind=tarfile.DIRTYPE, mode=0o700)
                 if normalized else entry(installer["PREFIX"] + "/source/data.txt", b"replacement"))
    archive = archive_factory([*valid_entries, duplicate])
    with pytest.raises(installer["InstallError"], match="^unsafe_archive_member$"):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)


@POSIX
@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE,
                                   tarfile.FIFOTYPE, b"V", tarfile.GNUTYPE_SPARSE, tarfile.CONTTYPE],
                         ids=["symlink", "hardlink", "char", "block", "fifo", "other", "gnu-sparse", "contiguous"])
def test_links_devices_fifos_and_unknown_types_never_extract(
        installer, root, valid_entries, archive_factory, kind):
    archive = archive_factory([*valid_entries, entry(installer["PREFIX"] + "/source/unsafe", kind=kind,
                                                   linkname="../../outside")])
    with pytest.raises(installer["InstallError"], match="^unsafe_archive_member$"):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)


@POSIX
@pytest.mark.parametrize("mode", [0o4600, 0o2600, 0o1600], ids=["setuid", "setgid", "sticky"])
def test_special_permission_bits_never_extract(installer, root, valid_entries, archive_factory, mode):
    archive = archive_factory([*valid_entries, entry(installer["PREFIX"] + "/source/unsafe", b"x", mode=mode)])
    with pytest.raises(installer["InstallError"], match="^unsafe_archive_member$"):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)


@POSIX
@pytest.mark.parametrize("case,status", [("foreign", "archive_prefix_mismatch"),
                                         ("missing-root", "archive_prefix_mismatch"),
                                         ("file-root", "archive_prefix_mismatch"),
                                         ("missing-parent", "unsafe_archive_parent"),
                                         ("file-parent", "unsafe_archive_parent")])
def test_source_prefix_and_directory_ancestry_are_required(
        installer, root, valid_entries, archive_factory, case, status):
    prefix = installer["PREFIX"]
    entries = valid_entries.copy()
    if case == "foreign":
        entries.append(entry("other-root/data.txt", b"foreign"))
    elif case == "missing-root":
        entries.pop(0)
    elif case == "file-root":
        entries[0] = entry(prefix, b"file")
    elif case == "missing-parent":
        entries.append(entry(prefix + "/absent/data.txt", b"untrusted"))
    else:
        entries.append(entry(prefix + "/source/data.txt/child", b"untrusted"))
    archive = archive_factory(entries)
    with pytest.raises(installer["InstallError"], match="^" + status + "$"):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)


@POSIX
def test_pax_path_override_cannot_hide_traversal(installer, root, valid_entries, archive_factory):
    unsafe = entry(installer["PREFIX"] + "/source/looks-safe", b"x", pax={"path": "../escape"})
    archive = archive_factory([*valid_entries, unsafe], archive_format=tarfile.PAX_FORMAT)
    with pytest.raises(installer["InstallError"], match="^unsafe_archive_path$"):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)


@POSIX
@pytest.mark.parametrize("cap", ["MAX_COMPRESSED", "MAX_EXPANDED", "MAX_FILE", "MAX_MEMBERS"])
@pytest.mark.parametrize("exceeded", [False, True], ids=["exact-boundary", "one-over-boundary"])
def test_archive_resource_limits_include_exact_boundaries(
        installer, root, valid_entries, archive_factory, limits, cap, exceeded):
    archive = archive_factory(valid_entries)
    boundary = {"MAX_COMPRESSED": archive.stat().st_size,
                "MAX_EXPANDED": len(gzip.decompress(archive.read_bytes())),
                "MAX_FILE": max(info.size for info, _ in valid_entries),
                "MAX_MEMBERS": len(valid_entries)}[cap]
    limits(**{cap: boundary - int(exceeded)})
    if exceeded:
        status = "download_size_limit" if cap == "MAX_COMPRESSED" else "archive_size_limit"
        with pytest.raises(installer["InstallError"], match="^" + status + "$"):
            installer["extract_reference"](root, archive)
        assert_unextracted(root)
    else:
        reference = installer["extract_reference"](root, archive)
        assert (reference / "source/data.txt").read_bytes() == PAYLOAD


@POSIX
def test_large_pax_metadata_counts_toward_expansion_limit(
        installer, root, valid_entries, archive_factory, limits):
    valid_entries[-1][0].pax_headers = {"comment": "x" * 20000}
    archive = archive_factory(valid_entries, archive_format=tarfile.PAX_FORMAT)
    limits(MAX_EXPANDED=10000)
    with pytest.raises(installer["InstallError"], match="^archive_size_limit$"):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)


@POSIX
@pytest.mark.parametrize("case", ["tar-body", "gzip-trailer"])
def test_digest_valid_truncated_archive_never_creates_member_files(
        installer, root, valid_entries, archive_factory, case):
    if case == "gzip-trailer":
        raw = archive_bytes(valid_entries)[:-8]
    else:
        directory = valid_entries[0][0].tobuf(format=tarfile.GNU_FORMAT)
        header, _ = entry(installer["PREFIX"] + "/truncated", b"x" * 4096)
        raw = gzip.compress(directory + header.tobuf(format=tarfile.GNU_FORMAT) + b"short", mtime=0)
    archive = archive_factory(raw=raw)
    with pytest.raises((installer["InstallError"], tarfile.TarError, EOFError, OSError)):
        installer["extract_reference"](root, archive)
    assert_unextracted(root)


@POSIX
@pytest.mark.parametrize("symlink", [False, True], ids=["existing-directory", "symlink-to-owned-outside"])
def test_existing_extraction_target_is_never_overwritten(
        installer, root, valid_entries, archive_factory, tmp_path, symlink):
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (outside / "sentinel").write_bytes(b"retain")
    destination = root.path / "reference"
    if symlink:
        destination.symlink_to(outside, target_is_directory=True)
    else:
        destination.mkdir(mode=0o700)
        (destination / "sentinel").write_bytes(b"retain")
    archive = archive_factory(valid_entries)
    with pytest.raises(FileExistsError):
        installer["extract_reference"](root, archive)
    assert (outside / "sentinel").read_bytes() == b"retain"
    assert {path.name for path in outside.iterdir()} == {"sentinel"}
    assert not (destination / installer["PREFIX"]).exists()
    if not symlink:
        assert (destination / "sentinel").read_bytes() == b"retain"


class Response:
    def __init__(self, body, *, length=None, url="https://release.example.invalid/archive", status=200, error=None):
        self.body = body
        self.headers = {} if length is None else {"Content-Length": length}
        self.url, self.status, self.error = url, status, error


@pytest.fixture
def transport(installer, monkeypatch):
    worker = installer["WORKER_SOURCE"]

    def configure(response, *, blocked=False):
        assert response.error is None or isinstance(response.error, (TimeoutError, http.client.IncompleteRead))
        fixture = {"body": base64.b64encode(response.body).decode("ascii"), "headers": response.headers,
                   "url": response.url, "status": response.status, "blocked": blocked,
                   "error": type(response.error).__name__ if response.error is not None else None}
        preamble = "_fixture = " + repr(fixture) + "\n" + """\
import base64
import http.client
import io
import socket
import time
import urllib.request

def fixture_forbidden(*args, **kwargs):
    raise AssertionError("Forbidden real network")

class FixtureResponse:
    def __init__(self):
        self.stream = io.BytesIO(base64.b64decode(_fixture["body"]))
        self.headers = _fixture["headers"]
        self.status = _fixture["status"]
    def __enter__(self): return self
    def __exit__(self, *args): self.stream.close()
    def geturl(self): return _fixture["url"]
    def read1(self, size):
        assert 0 < size <= 65536
        if _fixture["blocked"]: time.sleep(30)
        if _fixture["error"] == "TimeoutError": raise TimeoutError("synthetic body timeout")
        if _fixture["error"] == "IncompleteRead": raise http.client.IncompleteRead(b"partial")
        return self.stream.read(size)

class FixtureOpener:
    def open(self, request, *, timeout):
        assert request.full_url == URL and request.full_url.startswith("https://")
        assert timeout == 15
        return FixtureResponse()

def fixture_build(*handlers):
    assert isinstance(handlers[0], urllib.request.ProxyHandler) and handlers[0].proxies == {}
    assert isinstance(handlers[1], HTTPSRedirect)
    return FixtureOpener()

urllib.request.build_opener = fixture_build
socket.socket = fixture_forbidden
socket.getaddrinfo = fixture_forbidden
socket.create_connection = fixture_forbidden
"""
        # Only HTTP responses are simulated; the real worker and parent supervisor run.
        monkeypatch.setitem(installer, "WORKER_SOURCE", preamble + worker)
        if blocked:
            monkeypatch.setitem(installer, "DOWNLOAD_TIMEOUT_SECONDS", 0.15)
    return configure


@LINUX
def test_download_accepts_exact_size_and_extraction_rechecks_digest(
        installer, root, valid_entries, archive_factory, transport, limits, monkeypatch):
    archive = archive_factory(valid_entries)
    body = archive.read_bytes()
    limits(MAX_COMPRESSED=len(body))
    transport(Response(body, length=str(len(body))))
    accepted = installer["download"](root)
    assert accepted == root.path / "download.tar.gz"
    assert accepted.read_bytes() == body
    assert stat.S_IMODE(accepted.stat().st_mode) == 0o600
    assert accepted.stat().st_nlink == 1
    assert not (root.path / "download.part").exists()
    accepted.write_bytes(body + b"changed after download")
    limits(MAX_COMPRESSED=accepted.stat().st_size)
    monkeypatch.setattr(tarfile, "open", forbidden)
    with pytest.raises(installer["InstallError"], match="^archive_digest_mismatch$"):
        installer["extract_reference"](root, accepted)
    assert_unextracted(root)


@LINUX
@pytest.mark.parametrize("case,status", [("declared-too-large", "download_size_limit"),
                                         ("invalid-length", "download_size_limit"),
                                         ("body-too-large", "download_size_limit"),
                                         ("truncated", "download_truncated"),
                                         ("digest", "archive_digest_mismatch"),
                                         ("http", "https_required"), ("status", "download_failed"),
                                         ("deadline", "download_timeout")])
def test_download_rejects_untrusted_responses_without_extraction(
        installer, root, valid_entries, archive_factory, transport, limits, case, status):
    archive = archive_factory(valid_entries, expected_digest="0" * 64 if case == "digest" else None)
    body = archive.read_bytes()
    kwargs = {}
    if case == "declared-too-large":
        kwargs["length"] = str(len(body) + 1)
        limits(MAX_COMPRESSED=len(body))
    elif case == "invalid-length":
        kwargs["length"] = "not-a-size"
    elif case == "body-too-large":
        limits(MAX_COMPRESSED=len(body) - 1)
    elif case == "truncated":
        kwargs["length"] = str(len(body) + 1)
    elif case == "http":
        kwargs["url"] = "http://release.example.invalid/archive"
    elif case == "status":
        kwargs["status"] = 404
    transport(Response(body, **kwargs), blocked=case == "deadline")
    with pytest.raises(installer["InstallError"], match="^" + status + "$"):
        installer["download"](root)
    assert_unextracted(root)
    assert not (root.path / "download.tar.gz").exists()
    assert not (root.path / "download.part").exists()


@LINUX
@pytest.mark.parametrize("error", [TimeoutError("synthetic body timeout"), http.client.IncompleteRead(b"partial")],
                         ids=["body-timeout", "incomplete-read"])
def test_download_body_failures_report_primary_status_after_worker_cleanup(
        installer, root, valid_entries, archive_factory, transport, error):
    archive_factory(valid_entries)
    transport(Response(b"", error=error))
    with pytest.raises(installer["InstallError"], match="^download_failed$") as raised:
        installer["download"](root)
    assert raised.value.returncode == 23
    assert raised.value.secondary == ()
    assert_unextracted(root)
    assert not (root.path / "download.tar.gz").exists()
    assert not (root.path / "download.part").exists()
