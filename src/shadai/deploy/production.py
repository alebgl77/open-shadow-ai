"""Prepare a new, transferable Linux Compose kit without network or Docker access."""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import selectors
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

from shadai.deploy import production_control as control

MAX_ARCHIVE_BYTES = control.MAX_TOTAL_BYTES + 8 * 1024 * 1024
GIT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def _git(source: Path, arguments: list[str], *, limit: int) -> bytes:
    """Fixed local Git operations with bounded output, runtime and environment."""
    executable = shutil.which("git", path=GIT_PATH)
    if executable is None:
        raise control.KitError("git_required")
    command = [executable, "--no-pager", "--no-replace-objects", "--no-lazy-fetch",
               "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null", "-C", str(source), *arguments]
    environment = {"PATH": GIT_PATH, "LANG": "C", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
                   "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"}
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment)
    result = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + 60
            while selector.get_map():
                if time.monotonic() >= deadline:
                    raise control.KitError("git_limit_exceeded")
                for key, _ in selector.select(timeout=0.25):
                    chunk = os.read(key.fd, min(65536, limit + 1 - len(result)))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    result.extend(chunk)
                    if len(result) > limit:
                        raise control.KitError("git_limit_exceeded")
            if process.wait(timeout=max(0.1, deadline - time.monotonic())) != 0:
                raise control.KitError("git_failed")
        return bytes(result)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        if process.stdout is not None:
            process.stdout.close()


def _snapshot(source: Path):
    revision = _git(source, ["rev-parse", "--verify", "HEAD^{commit}"], limit=128).decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise control.KitError("invalid_source_revision")
    tree = _git(source, ["rev-parse", "--verify", revision + "^{tree}"], limit=128).decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", tree):
        raise control.KitError("invalid_source_revision")
    listing = _git(source, ["ls-tree", "-rz", "--full-tree", tree], limit=2 * 1024 * 1024)
    expected = {}
    try:
        for record in listing.split(b"\0"):
            if not record:
                continue
            metadata, raw_name = record.split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split(" ")
            name = control.safe_source_relative(raw_name.decode("utf-8"))
            if mode not in ("100644", "100755") or kind != "blob" or name in expected:
                raise control.KitError("unsafe_source_entry")
            expected[name] = object_id
    except (UnicodeError, ValueError) as exc:
        raise control.KitError("unsafe_source_entry") from exc
    if not 1 <= len(expected) <= control.MAX_FILES - 32:
        raise control.KitError("source_limit_exceeded")
    archive = _git(source, ["archive", "--format=tar", tree], limit=MAX_ARCHIVE_BYTES)
    files = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as source_tar:
            for entry in source_tar:
                name = entry.name.rstrip("/") if entry.isdir() else entry.name
                control.safe_source_relative(name)
                if entry.isdir():
                    if not any(path.startswith(name + "/") for path in expected):
                        raise control.KitError("unsafe_source_entry")
                    continue
                if not entry.isfile() or name not in expected or name in files or entry.size > control.MAX_FILE_BYTES:
                    raise control.KitError("unsafe_source_entry")
                total += entry.size
                if total > control.MAX_TOTAL_BYTES - 1024 * 1024:
                    raise control.KitError("source_limit_exceeded")
                reader = source_tar.extractfile(entry)
                if reader is None:
                    raise control.KitError("unsafe_source_entry")
                with reader:
                    raw = reader.read(control.MAX_FILE_BYTES + 1)
                if len(raw) != entry.size:
                    raise control.KitError("unsafe_source_entry")
                blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
                if blob != expected[name]:
                    # export-ignore/export-subst or an attribute transformation
                    # must not silently change the identified Git tree.
                    raise control.KitError("source_archive_mismatch")
                files[name] = raw
    except (tarfile.TarError, UnicodeError) as exc:
        raise control.KitError("unsafe_source_archive") from exc
    if files.keys() != expected.keys():
        raise control.KitError("source_archive_mismatch")
    return revision, tree, files


def _new_output(output: Path) -> int:
    if ".." in output.parts or output.name in ("", ".", ".."):
        raise control.KitError("unsafe_path")
    parent = control.open_directory(output.parent)
    try:
        # Exclusive mkdir: an existing empty directory, link or file is refused.
        os.mkdir(output.name, mode=0o700, dir_fd=parent)
        descriptor = os.open(output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        control._directory(os.fstat(descriptor), private=True)
        return descriptor
    finally:
        os.close(parent)


def _write(root_fd, relative, raw, *, mode=0o600):
    control.safe_relative(relative)
    pieces = relative.split("/")
    descriptor = os.dup(root_fd)
    try:
        for part in pieces[:-1]:
            try:
                os.mkdir(part, mode=0o755, dir_fd=descriptor)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            control._directory(os.fstat(descriptor))
        file_fd = os.open(pieces[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=descriptor)
        with os.fdopen(file_fd, "wb") as writer:
            writer.write(raw)
            writer.flush()
            os.fsync(writer.fileno())
    finally:
        os.close(descriptor)


def _empty_directory(root_fd, relative):
    pieces = relative.split("/")
    descriptor = os.dup(root_fd)
    try:
        for part in pieces:
            try:
                os.mkdir(part, mode=0o700, dir_fd=descriptor)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            control._directory(os.fstat(descriptor), private=True)
    finally:
        os.close(descriptor)


def _load_configuration(path):
    if path is None:
        return control.validate_config(control.DRAFT_CONFIG, draft=True), False
    parent = control.open_directory(path.parent)
    try:
        raw = control.read_public(parent, path.name, limit=65536)
    finally:
        os.close(parent)
    return control.validate_config(control.parse_json(raw)), True


def prepare(source_tree: Path, output: Path, config: Path | None = None) -> dict:
    control.linux_only()
    if any(".." in Path(path).parts for path in (source_tree, output) if path is not None):
        raise control.KitError("unsafe_path")
    source_tree = Path(os.path.abspath(source_tree))
    output = Path(os.path.abspath(output))
    config = Path(os.path.abspath(config)) if config is not None else None
    conf, configured = _load_configuration(config)
    # Freeze and validate the whole public snapshot before creating any output.
    revision, tree, snapshot = _snapshot(source_tree)
    previous_umask = os.umask(0o077)
    descriptor = None
    try:
        descriptor = _new_output(output)
        os.umask(0o022)
        files = {}
        for relative, raw in snapshot.items():
            name = "source/" + relative
            _write(descriptor, name, raw, mode=0o644)
            files[name] = hashlib.sha256(raw).hexdigest()
        from shadai.deploy.production_compose import render
        generated = render(conf, revision, output / "source")
        generated = dict(generated)
        if conf["declared_applications"]:
            # Reuse the server's existing pure catalog/mapping validation on the
            # frozen public files. No database or application settings are loaded.
            from types import SimpleNamespace

            from shadai.engine.catalog_loader import load_catalog_from_yaml
            from shadai.engine.declared_applications import load_declared_applications
            items = load_catalog_from_yaml(str(output / "source/catalog/builtin"), str(output / "source/catalog/local"))
            index = SimpleNamespace(items={item.catalog_item_id: item for item in items})
            rules = {"version": 1, "applications": conf["declared_applications"]}
            mapping_raw = control.json_bytes(rules)
            if generated.get("config/declared-applications.json") not in (mapping_raw, mapping_raw.decode("utf-8")):
                raise control.KitError("mapping_render_mismatch")
            _write(descriptor, "config/declared-applications.json", mapping_raw, mode=0o644)
            files["config/declared-applications.json"] = hashlib.sha256(mapping_raw).hexdigest()
            try:
                load_declared_applications(str(output / "config/declared-applications.json"), index)
            except RuntimeError as exc:
                raise control.KitError("invalid_configuration") from exc
            del generated["config/declared-applications.json"]
        generated.update({"control.py": Path(control.__file__).read_bytes(), "compose.env": b"",
                          "config/production.json": control.json_bytes(conf)})
        for relative, value in generated.items():
            if relative not in control.GENERATED_FILES:
                raise control.KitError("unsafe_generated_path")
            raw = value.encode("utf-8") if isinstance(value, str) else value
            if not isinstance(raw, bytes) or len(raw) > control.MAX_FILE_BYTES:
                raise control.KitError("generated_limit_exceeded")
            public_mount = relative.startswith("nginx/") or relative in {"config/shadai.yaml", "config/sources.yaml"}
            mode = 0o644 if public_mount else 0o600
            _write(descriptor, relative, raw, mode=mode)
            files[relative] = hashlib.sha256(raw).hexdigest()
        for relative in ("secrets", "secrets/continuous", "secrets/tls", "certificates"):
            _empty_directory(descriptor, relative)
        manifest = {"version": 1, "configured": configured, "source_revision": revision, "source_tree": tree,
                    "config": conf, "files": files}
        total_bytes = sum(len(raw) for raw in snapshot.values()) + sum(
            len(value.encode("utf-8") if isinstance(value, str) else value) for value in generated.values())
        if len(files) > control.MAX_FILES or total_bytes > control.MAX_TOTAL_BYTES:
            raise control.KitError("generated_limit_exceeded")
        # Last file is the completion marker. Partial private output is retained
        # for inspection on failure; it is never recursively removed or reused.
        manifest_raw = control.json_bytes(manifest)
        if len(manifest_raw) > control.MAX_JSON_BYTES:
            raise control.KitError("generated_limit_exceeded")
        _write(descriptor, "manifest.json", manifest_raw)
        os.fsync(descriptor)
        return manifest
    finally:
        os.umask(previous_umask)
        if descriptor is not None:
            os.close(descriptor)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    command = sub.add_parser("prepare")
    command.add_argument("--source-tree", type=Path, required=True)
    command.add_argument("--output", type=Path, required=True)
    command.add_argument("--config", type=Path)
    args = parser.parse_args(argv)
    try:
        manifest = prepare(args.source_tree, args.output, args.config)
        print(control.json_bytes({"status": "prepared" if manifest["configured"] else "configuration_required",
                                  "source_revision": manifest["source_revision"]}).decode("ascii"), end="")
        return 0
    except control.KitError as exc:
        print(control.json_bytes({"status": str(exc)}).decode("ascii"), end="")
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        print('{"status": "preparation_failed"}')
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
