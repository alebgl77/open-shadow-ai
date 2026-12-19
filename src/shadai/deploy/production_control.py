"""Linux production kit controller. Copied verbatim into each prepared kit.

check is offline and reads public files only. Docker commands are explicit
operator actions. This file deliberately depends only on the standard library.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata
import uuid
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

MAX_FILES = 4096
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_JSON_BYTES = 2 * 1024 * 1024
GENERATED_FILES = {
    "control.py", "compose.production.json", "compose.env", "config/production.json",
    "config/shadai.yaml", "config/sources.yaml", "config/declared-applications.json", "nginx/production.conf",
}
CORE = (
    "postgres", "clickhouse", "redis", "migrate", "api", "ingest-worker",
    "correlation-worker", "purge-worker", "frontend", "tls-edge",
)
COLLECTORS = ("netskope-prepare", "netskope-collector", "zscaler-prepare", "zscaler-collector")
CORE_SECRETS = (
    "pg_password", "redis_password", "ch_password", "jwt_secret", "encryption_key", "agent_api_key",
)
COLLECTOR_SECRETS = ("netskope-api-key", "netskope-vendor-token", "zscaler-api-key", "zscaler-ingress-key")
EDGE_DEFAULTS = {
    "edge_subnet": "172.30.0.0/24", "edge_frontend_ip": "172.30.0.2",
    "edge_api_ip": "172.30.0.3", "edge_tls_ip": "172.30.0.4",
}
OPTION_DEFAULTS = {"use_core_ca": False, "use_netskope_ca": False}
CONFIG_FIELDS = {
    "version", "deployment_id", "public_host", "zscaler_host", "netskope_origin",
    "netskope_start_epoch", "netskope_collector_id", "netskope_site_id",
    "zscaler_collector_id", "zscaler_feed_id", "tenant_id", "declared_applications", *EDGE_DEFAULTS, *OPTION_DEFAULTS,
}
DRAFT_CONFIG = {
    "version": 1, "deployment_id": "shadai-draft", "public_host": "console.example.invalid",
    "zscaler_host": "zscaler.example.invalid", "netskope_origin": "https://tenant.example.invalid",
    "netskope_start_epoch": 1, "netskope_collector_id": "netskope-applications",
    "netskope_site_id": "default", "zscaler_collector_id": "zscaler-web",
    "zscaler_feed_id": "web-feed", "tenant_id": "00000000-0000-4000-8000-000000000001",
    "declared_applications": [], **EDGE_DEFAULTS, **OPTION_DEFAULTS,
}


class KitError(ValueError):
    """Fixed, non-sensitive public error code."""


def linux_only() -> None:
    if os.name != "posix" or sys.platform != "linux":
        raise KitError("linux_required")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise KitError("invalid_json")
        result[key] = value
    return result


def parse_json(raw: bytes):
    if len(raw) > MAX_JSON_BYTES:
        raise KitError("invalid_json")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(KitError("invalid_json")))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise KitError("invalid_json") from exc


def json_bytes(value) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _host(value, *, draft=False) -> bool:
    if not isinstance(value, str) or not 3 <= len(value) <= 253 or value != value.lower():
        return False
    labels = value.split(".")
    if len(labels) < 2 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels):
        return False
    if labels[-1].isdigit() or (not draft and labels[-1] in {"invalid", "test", "localhost", "local"}):
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        return True


def validate_config(value, *, draft=False) -> dict:
    if (not isinstance(value, dict) or set(value) - CONFIG_FIELDS
            or CONFIG_FIELDS - set(EDGE_DEFAULTS) - set(OPTION_DEFAULTS) - {"declared_applications"} - set(value)):
        raise KitError("invalid_configuration")
    conf = {"declared_applications": [], **EDGE_DEFAULTS, **OPTION_DEFAULTS, **value}
    if any(type(conf[key]) is not bool for key in OPTION_DEFAULTS):
        raise KitError("invalid_configuration")
    if any(not isinstance(conf[key], str) for key in EDGE_DEFAULTS):
        raise KitError("invalid_configuration")
    if type(conf["version"]) is not int or conf["version"] != 1:
        raise KitError("invalid_configuration")
    if not isinstance(conf["deployment_id"], str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", conf["deployment_id"]):
        raise KitError("invalid_configuration")
    if not _host(conf["public_host"], draft=draft) or not _host(conf["zscaler_host"], draft=draft):
        raise KitError("invalid_configuration")
    if conf["public_host"] == conf["zscaler_host"]:
        raise KitError("invalid_configuration")
    try:
        origin = conf["netskope_origin"]
        parsed = urlsplit(origin)
        if (not isinstance(origin, str) or parsed.scheme != "https" or parsed.username is not None
                or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
                or parsed.port not in (None, 443) or not _host(parsed.hostname, draft=draft)
                or parsed.netloc != parsed.hostname + (":443" if parsed.port == 443 else "")):
            raise KitError("invalid_configuration")
        tenant = conf["tenant_id"]
        if not isinstance(tenant, str) or str(uuid.UUID(tenant)) != tenant or uuid.UUID(tenant).int == 0:
            raise KitError("invalid_configuration")
        subnet = ipaddress.IPv4Network(conf["edge_subnet"], strict=True)
        private_ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        if subnet.prefixlen != 24 or not any(subnet.subnet_of(ipaddress.IPv4Network(x)) for x in private_ranges):
            raise KitError("invalid_configuration")
        addresses = [ipaddress.IPv4Address(conf[x]) for x in ("edge_frontend_ip", "edge_api_ip", "edge_tls_ip")]
        if len(set(addresses)) != 3 or any(x not in subnet or x in (subnet.network_address, subnet.broadcast_address)
                                          for x in addresses):
            raise KitError("invalid_configuration")
    except (ValueError, TypeError, AttributeError) as exc:
        raise KitError("invalid_configuration") from exc
    if type(conf["netskope_start_epoch"]) is not int or not 1 <= conf["netskope_start_epoch"] <= 2**63 - 1:
        raise KitError("invalid_configuration")
    for key in ("netskope_collector_id", "netskope_site_id", "zscaler_collector_id", "zscaler_feed_id"):
        if not isinstance(conf[key], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", conf[key]):
            raise KitError("invalid_configuration")
    validate_declared_applications(conf["declared_applications"])
    return conf


def validate_declared_applications(applications):
    if not isinstance(applications, list) or len(applications) > 256:
        raise KitError("invalid_configuration")
    if len(json_bytes({"version": 1, "applications": applications})) > 65536:
        raise KitError("invalid_configuration")
    seen = set()
    for rule in applications:
        limits = {"parser_version": 255, "source_type": 255, "reported_name": 2048, "catalog_item_id": 100}
        if not isinstance(rule, dict) or set(rule) != set(limits):
            raise KitError("invalid_configuration")
        for key, limit in limits.items():
            value = rule[key]
            if (not isinstance(value, str) or not 0 < len(value) <= limit
                    or any(unicodedata.category(x) in {"Cc", "Cs"} for x in value)):
                raise KitError("invalid_configuration")
        adapter = (rule["parser_version"], rule["source_type"])
        identity = (*adapter, rule["reported_name"])
        supported = {("netskope-application-v1", "casb"), ("zscaler-cloud-nss-web-v1", "proxy")}
        if adapter not in supported or identity in seen:
            raise KitError("invalid_configuration")
        seen.add(identity)


def safe_relative(value: str) -> str:
    if (not isinstance(value, str) or not value or len(value) > 512 or "\\" in value or "\x00" in value
            or any(ord(x) < 32 or ord(x) > 126 for x in value) or ":" in value):
        raise KitError("unsafe_path")
    parts = PurePosixPath(value).parts
    if value.startswith("/") or any(x in ("", ".", "..") for x in value.split("/")) or not parts:
        raise KitError("unsafe_path")
    return value


def safe_source_relative(value: str) -> str:
    safe_relative(value)
    parts = PurePosixPath(value).parts
    forbidden = {".git", ".aws", ".ssh", ".codex", ".agents", ".tierdecay", "secrets"}
    if (any(x.lower() in forbidden for x in parts) or any(x == ".env" for x in parts)
            or PurePosixPath(value).suffix.lower() in {".pem", ".key", ".p12", ".pfx", ".jks"}):
        raise KitError("private_source_path")
    return value


def _directory(info, *, private=False, ancestors=False) -> None:
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()):
        raise KitError("unsafe_directory")
    mode = stat.S_IMODE(info.st_mode)
    # Root-owned sticky system temporary directories cannot replace a private,
    # operator-owned child. Other writable ancestors are refused.
    sticky_root = ancestors and info.st_uid == 0 and bool(mode & stat.S_ISVTX)
    if (private and mode != 0o700) or (mode & 0o022 and not sticky_root):
        raise KitError("unsafe_directory")


def open_directory(path: Path, *, private=False) -> int:
    linux_only()
    raw = Path(path)
    if ".." in raw.parts:
        raise KitError("unsafe_path")
    absolute = Path(os.path.abspath(raw))
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _directory(os.fstat(descriptor), ancestors=True)
        for component in absolute.parts[1:]:
            new = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = new
            _directory(os.fstat(descriptor), ancestors=True)
        _directory(os.fstat(descriptor), private=private)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _parent(root_fd: int, relative: str):
    parts = safe_relative(relative).split("/")
    descriptor = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = new
            _directory(os.fstat(descriptor))
        return descriptor, parts[-1]
    except BaseException:
        os.close(descriptor)
        raise


def read_public(root_fd: int, relative: str, *, limit=MAX_FILE_BYTES) -> bytes:
    descriptor, name = _parent(root_fd, relative)
    try:
        file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        try:
            info = os.fstat(file_fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in (0, os.geteuid())
                    or stat.S_IMODE(info.st_mode) not in (0o600, 0o644, 0o444) or info.st_size > limit):
                raise KitError("unsafe_public_file")
            runtime_public = relative.startswith(("source/", "nginx/")) or relative in {
                "config/shadai.yaml", "config/sources.yaml", "config/declared-applications.json"}
            if runtime_public and stat.S_IMODE(info.st_mode) not in (0o644, 0o444):
                raise KitError("unsafe_public_file")
            result = bytearray()
            while len(result) <= limit:
                chunk = os.read(file_fd, min(65536, limit + 1 - len(result)))
                if not chunk:
                    break
                result.extend(chunk)
            if len(result) > limit:
                raise KitError("public_file_too_large")
            end = os.fstat(file_fd)
            if (end.st_ino, end.st_size, end.st_mtime_ns, end.st_ctime_ns) != (
                    info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns):
                raise KitError("public_file_changed")
            return bytes(result)
        finally:
            os.close(file_fd)
    finally:
        os.close(descriptor)


def _metadata(root_fd: int, relative: str, *, owners, modes, max_bytes=4096):
    descriptor, name = _parent(root_fd, relative)
    try:
        info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in owners
                or stat.S_IMODE(info.st_mode) not in modes or not 1 <= info.st_size <= max_bytes):
            raise KitError("unsafe_input_file")
        return info
    finally:
        os.close(descriptor)


def _private_directory(root_fd, relative):
    descriptor, name = _parent(root_fd, relative)
    try:
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
        try:
            _directory(os.fstat(child), private=True)
        finally:
            os.close(child)
    finally:
        os.close(descriptor)


def validate_inputs(root_fd: int, stage: str, config: dict):
    owners = (0, os.geteuid())
    _private_directory(root_fd, "secrets")
    if stage == "core":
        for name in CORE_SECRETS:
            _metadata(root_fd, "secrets/" + name + ".txt", owners=owners, modes=(0o444,))
        _private_directory(root_fd, "secrets/tls")
        _metadata(root_fd, "secrets/tls/privatekey.pem", owners=(101,), modes=(0o400,), max_bytes=65536)
        _metadata(root_fd, "secrets/tls/fullchain.pem", owners=owners, modes=(0o444, 0o644), max_bytes=1024 * 1024)
    else:
        _private_directory(root_fd, "secrets/continuous")
        for name in COLLECTOR_SECRETS:
            _metadata(root_fd, "secrets/continuous/" + name, owners=owners, modes=(0o400,))
        for field, name in (("use_core_ca", "core-ca.pem"), ("use_netskope_ca", "netskope-ca.pem")):
            if config[field]:
                _private_directory(root_fd, "certificates")
                _metadata(root_fd, "certificates/" + name, owners=owners, modes=(0o444, 0o644), max_bytes=262144)


def validate_bundle(root: Path, *, stage="core", require_inputs=True) -> dict:
    """No subprocess, socket, DNS or secret-file read is performed here."""
    if stage not in {"core", "collectors"}:
        raise KitError("invalid_stage")
    descriptor = open_directory(root, private=True)
    try:
        manifest = parse_json(read_public(descriptor, "manifest.json", limit=MAX_JSON_BYTES))
        expected = {"version", "configured", "source_revision", "source_tree", "config", "files"}
        if (not isinstance(manifest, dict) or set(manifest) != expected or type(manifest["version"]) is not int
                or manifest["version"] != 1 or type(manifest["configured"]) is not bool):
            raise KitError("invalid_manifest")
        for key in ("source_revision", "source_tree"):
            if not isinstance(manifest[key], str) or not re.fullmatch(r"[0-9a-f]{40}", manifest[key]):
                raise KitError("invalid_manifest")
        manifest["config"] = validate_config(manifest["config"], draft=not manifest["configured"])
        files = manifest["files"]
        required = {"control.py", "compose.production.json", "compose.env", "config/production.json"}
        if (not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES or not required.issubset(files)
                or not all(isinstance(x, str) for x in files) or not any(x.startswith("source/") for x in files)):
            raise KitError("invalid_manifest")
        total = 0
        for relative, digest in files.items():
            safe_relative(relative)
            if (relative == "manifest.json" or relative == ".env" or relative.startswith(("secrets/", "certificates/"))
                    or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise KitError("invalid_manifest")
            if relative.startswith("source/"):
                safe_source_relative(relative[len("source/"):])
            elif relative not in GENERATED_FILES:
                raise KitError("invalid_manifest")
            raw = read_public(descriptor, relative)
            total += len(raw)
            if total > MAX_TOTAL_BYTES or hashlib.sha256(raw).hexdigest() != digest:
                raise KitError("integrity_failed")
        if parse_json(read_public(descriptor, "config/production.json")) != manifest["config"]:
            raise KitError("configuration_mismatch")
        applications = manifest["config"]["declared_applications"]
        mapping_path = "config/declared-applications.json"
        if applications:
            if (mapping_path not in files or parse_json(read_public(descriptor, mapping_path))
                    != {"version": 1, "applications": applications}):
                raise KitError("configuration_mismatch")
        elif mapping_path in files:
            raise KitError("configuration_mismatch")
        _inventory(descriptor, files)
        if not manifest["configured"]:
            raise KitError("configuration_required")
        if require_inputs:
            validate_inputs(descriptor, stage, manifest["config"])
        return manifest
    finally:
        os.close(descriptor)


def _inventory(root_fd: int, files: dict):
    """Reject additional build-context files and links without entering secret trees."""
    expected_dirs = {"secrets", "secrets/continuous", "secrets/tls", "certificates"}
    for relative in files:
        expected_dirs.update(str(x) for x in PurePosixPath(relative).parents if str(x) != ".")
    seen = set()

    def walk(descriptor, prefix=""):
        with os.scandir(descriptor) as entries:
            for entry in entries:
                relative = prefix + entry.name
                info = entry.stat(follow_symlinks=False)
                if relative in ("secrets", "certificates"):
                    _directory(info, private=True)
                    continue
                if relative == "runtime":
                    _runtime_metadata(root_fd)
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if relative not in expected_dirs:
                        raise KitError("unexpected_public_path")
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                    try:
                        _directory(os.fstat(child))
                        if stat.S_IMODE(os.fstat(child).st_mode) != 0o755:
                            raise KitError("unsafe_directory")
                        walk(child, relative + "/")
                    finally:
                        os.close(child)
                elif relative == ".env":
                    # bootstrap may create this; Docker receives a fixed empty
                    # --env-file and an environment whitelist, never this file.
                    _metadata(root_fd, relative, owners=(0, os.geteuid()), modes=(0o600,), max_bytes=65536)
                elif relative == "manifest.json" or relative in files:
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise KitError("unsafe_public_file")
                    seen.add(relative)
                else:
                    raise KitError("unexpected_public_path")
    walk(root_fd)
    if seen != set(files) | {"manifest.json"}:
        raise KitError("integrity_failed")


def docker_environment() -> dict:
    # Never inherit COMPOSE_*, DOCKER_CONTEXT, proxy variables, credentials,
    # PYTHONPATH, shell startup settings, or an alternate Docker executable.
    result = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
    result["COMPOSE_DISABLE_ENV_FILE"] = "true"
    return result


def _runtime_metadata(root_fd):
    _private_directory(root_fd, "runtime")
    descriptor, name = _parent(root_fd, "runtime/docker-config")
    try:
        with os.scandir(descriptor) as entries:
            if {entry.name for entry in entries} != {"docker-config"}:
                raise KitError("unsafe_docker_configuration")
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
        try:
            _directory(os.fstat(child), private=True)
            with os.scandir(child) as entries:
                for count, entry in enumerate(entries, 1):
                    if count > 128 or not re.fullmatch(r"[0-9a-f]{32}", entry.name):
                        raise KitError("unsafe_docker_configuration")
                    _directory(entry.stat(follow_symlinks=False), private=True)
        finally:
            os.close(child)
    finally:
        os.close(descriptor)


def _docker_config_directory(root):
    descriptor = open_directory(root, private=True)
    child = None
    previous_umask = os.umask(0o077)
    try:
        try:
            os.mkdir("runtime", mode=0o700, dir_fd=descriptor)
        except FileExistsError:
            pass
        child = os.open("runtime", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
        _directory(os.fstat(child), private=True)
        try:
            os.mkdir("docker-config", mode=0o700, dir_fd=child)
        except FileExistsError:
            pass
        _runtime_metadata(descriptor)
        config_fd = os.open("docker-config", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=child)
        try:
            name = secrets.token_hex(16)
            os.mkdir(name, mode=0o700, dir_fd=config_fd)
        finally:
            os.close(config_fd)
        return root / "runtime/docker-config" / name
    finally:
        os.umask(previous_umask)
        if child is not None:
            os.close(child)
        os.close(descriptor)


def _remove_owned_cli_state(root, path):
    """Remove only the newly owned per-call directory, using bounded dirfd walks."""
    if path.parent != root / "runtime/docker-config" or not re.fullmatch(r"[0-9a-f]{32}", path.name):
        raise KitError("docker_state_cleanup_required")
    parent = open_directory(path.parent, private=True)
    directory = None
    budget = [0, 0]
    try:
        directory = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        identity = os.fstat(directory)
        _directory(identity, private=True)
        if identity.st_uid != os.geteuid():
            raise KitError("docker_state_cleanup_required")

        def walk(descriptor, *, remove=False, depth=0):
            if depth > 16:
                raise KitError("docker_state_cleanup_required")
            with os.scandir(descriptor) as entries:
                for entry in entries:
                    info = entry.stat(follow_symlinks=False)
                    budget[0] += 1
                    budget[1] += info.st_size
                    if (budget[0] > 4096 or budget[1] > MAX_TOTAL_BYTES or info.st_uid != os.geteuid()
                            or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022)):
                        raise KitError("docker_state_cleanup_required")
                    if stat.S_ISDIR(info.st_mode):
                        child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                        try:
                            opened = os.fstat(child)
                            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                                raise KitError("docker_state_cleanup_required")
                            walk(child, remove=remove, depth=depth + 1)
                        finally:
                            os.close(child)
                        if remove:
                            os.rmdir(entry.name, dir_fd=descriptor)
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        if remove:
                            os.unlink(entry.name, dir_fd=descriptor)
                    elif stat.S_ISLNK(info.st_mode):
                        # Unlink the owned link itself, never follow its target.
                        if remove:
                            os.unlink(entry.name, dir_fd=descriptor)
                    else:
                        raise KitError("docker_state_cleanup_required")
        # Validate all limits before removing anything. A second bounded walk
        # rejects changes rather than following newly substituted objects.
        walk(directory)
        budget[:] = [0, 0]
        walk(directory, remove=True)
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino):
            raise KitError("docker_state_cleanup_required")
        os.rmdir(path.name, dir_fd=parent)
    finally:
        if directory is not None:
            os.close(directory)
        os.close(parent)


def _observe_exit(process):
    # WNOWAIT keeps the session leader's PID reserved until owned-group teardown;
    # no poll()/wait() may reap it before the last killpg call.
    return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def _reap_owned_group(process):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass
        if sig == signal.SIGTERM:
            time.sleep(0.1)
    return process.wait(timeout=5)


def _compose(root: Path, manifest: dict, arguments: list[str], *, timeout=360, capture=False):
    cli_config = _docker_config_directory(root)
    command = ["docker", "--host", "unix:///var/run/docker.sock", "--config", str(cli_config),
               "compose", "--project-name", "shadai-" + manifest["config"]["deployment_id"],
               "--project-directory", str(root), "--env-file", str(root / "compose.env"),
               "--file", str(root / "compose.production.json"), *arguments]
    process = None
    try:
        process = subprocess.Popen(command, cwd=root, env=docker_environment(),
                                   stdout=subprocess.PIPE if capture else None, start_new_session=True)
        raw = bytearray()
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            if capture:
                selector.register(process.stdout, selectors.EVENT_READ)
            while not _observe_exit(process):
                if time.monotonic() >= deadline:
                    raise KitError("docker_command_timed_out")
                if not selector.get_map():
                    time.sleep(0.05)
                    continue
                for key, _ in selector.select(timeout=0.05):
                    chunk = os.read(key.fd, min(65536, 262145 - len(raw)))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    raw.extend(chunk)
                    if len(raw) > 262144:
                        raise KitError("docker_inspection_failed")
        returncode = _reap_owned_group(process)
        if capture:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                tail_deadline = time.monotonic() + 2
                while True:
                    if time.monotonic() >= tail_deadline:
                        raise KitError("docker_inspection_failed")
                    if not selector.select(timeout=0.05):
                        continue
                    tail = os.read(process.stdout.fileno(), min(65536, 262145 - len(raw)))
                    if not tail:
                        break
                    raw.extend(tail)
                    if len(raw) > 262144:
                        raise KitError("docker_inspection_failed")
        if capture and returncode:
            raise KitError("docker_inspection_failed")
        return bytes(raw) if capture else returncode
    finally:
        if process is not None:
            if process.returncode is None:
                _reap_owned_group(process)
            if process.stdout is not None:
                process.stdout.close()
        _remove_owned_cli_state(root, cli_config)


def _core_running(root, manifest):
    # migrate is a completed one-shot job, never a long-running healthy service.
    required = set(CORE) - {"migrate"}
    raw = _compose(root, manifest, ["ps", "--all", "--format", "json", *sorted(required)], capture=True)
    try:
        try:
            rows = parse_json(raw)
            rows = rows if isinstance(rows, list) else [rows]
        except KitError:
            rows = [parse_json(line) for line in raw.splitlines() if line.strip()]
        found = {}
        for row in rows:
            if not isinstance(row, dict) or row.get("Service") in found:
                raise KitError("core_not_running")
            found[row.get("Service")] = row
        if set(found) != required or any(row.get("State") != "running" or row.get("Health") != "healthy"
                                         for row in found.values()):
            raise KitError("core_not_running")
    except (ValueError, TypeError) as exc:
        raise KitError("core_not_running") from exc


def operate(root: Path, action: str, *, stage="core", legacy_writers_stopped=False):
    linux_only()
    if action not in {"build", "core-start", "core-stop", "collectors-start", "collectors-stop", "status"}:
        raise KitError("invalid_action")
    root = Path(os.path.abspath(root))
    selected_stage = "collectors" if action.startswith("collectors-") else (
        stage if action in {"build", "status"} else "core")
    if selected_stage not in {"core", "collectors"}:
        raise KitError("invalid_stage")
    manifest = validate_bundle(root, stage=selected_stage, require_inputs=action.endswith("-start"))
    services = list(CORE if selected_stage == "core" else COLLECTORS)
    profiles = ["--profile", "netskope", "--profile", "zscaler"] if selected_stage == "collectors" else []
    if action == "build":
        return _compose(root, manifest, profiles + ["build", *services], timeout=3600)
    if action == "status":
        return _compose(root, manifest, profiles + ["ps", "--all", *services])
    if action.endswith("-stop"):
        return _compose(root, manifest, profiles + ["stop", "--timeout", "60", *services])
    if action == "collectors-start":
        _core_running(root, manifest)
        for service in ("netskope-prepare", "zscaler-prepare"):
            result = _compose(root, manifest, profiles + ["run", "--rm", "--no-deps", "--no-build",
                                                          "--pull", "never", service])
            if result:
                return result
        return _compose(root, manifest, profiles + ["up", "--detach", "--no-deps", "--no-build", "--pull", "never",
                                                   "--wait", "--wait-timeout", "180",
                                                   "netskope-collector", "zscaler-collector"])
    if not legacy_writers_stopped:
        raise KitError("legacy_writers_assertion_required")
    result = _compose(root, manifest, ["up", "--detach", "--no-build", "--pull", "never", *CORE])
    if result:
        return result
    deadline = time.monotonic() + 180
    for attempt in range(30):
        result = _compose(root, manifest, ["exec", "-T", "api", "python", "/app/entrypoint.py", "python", "-m",
                                           "shadai.workers.redis_lifecycle", "reconcile", "--execute",
                                           "--legacy-writers-stopped"], timeout=15)
        if result == 0:
            break
        if attempt == 29 or time.monotonic() >= deadline:
            return result
        time.sleep(2)
    return _compose(root, manifest, ["up", "--detach", "--no-build", "--pull", "never", "--wait",
                                      "--wait-timeout", "180", *CORE])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("check", "build", "core-start", "core-stop", "collectors-start", "collectors-stop", "status"):
        command = sub.add_parser(action)
        if action in ("check", "build", "status"):
            command.add_argument("--stage", choices=("core", "collectors"), default="core")
        if action == "core-start":
            command.add_argument("--legacy-writers-stopped", action="store_true")
    args = parser.parse_args(argv)
    root = Path(__file__).absolute().parent
    try:
        if args.action == "check":
            validate_bundle(root, stage=args.stage)
            print(json.dumps({"status": "offline_check_passed", "stage": args.stage}))
            return 0
        return operate(root, args.action, stage=getattr(args, "stage", "core"),
                       legacy_writers_stopped=getattr(args, "legacy_writers_stopped", False))
    except KitError as exc:
        print(json.dumps({"status": str(exc)}))
    except (OSError, ValueError, subprocess.SubprocessError):
        print(json.dumps({"status": "operation_failed"}))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
