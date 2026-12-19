"""Prepare private Linux collector state from explicitly mounted read-only inputs.

No application configuration is loaded. Source projections may be symlinks (Kubernetes
Secrets); they must come from an operator-controlled read-only mount. Destination
components never follow symlinks. Existing state is validated, never repaired.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import secrets
import stat
import sys
from pathlib import Path


class CredentialPreparationError(RuntimeError):
    """Fixed, secret-free error suitable for init-container logs."""


def _directory(parent: int, name: str, uid: int, gid: int) -> int:
    created = False
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
        created = True
    except FileExistsError:
        pass
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if created:
            # Normalize only our new child while its creator still owns it.
            # A Kubernetes volume root may be setgid, and umask may remove bits.
            os.fchmod(descriptor, 0o700)
            if (os.getuid(), os.getgid()) != (uid, gid):
                os.fchown(descriptor, uid, gid)
            os.fsync(parent)
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
            uid,
            gid,
            0o700,
        ):
            raise CredentialPreparationError("unsafe_private_directory")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _existing(directory: int, name: str, uid: int, gid: int) -> bytes | None:
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_size > 4096
        or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o400)
    ):
        raise CredentialPreparationError("unsafe_private_credential")
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (info.st_dev, info.st_ino) != (opened.st_dev, opened.st_ino):
            raise CredentialPreparationError("private_credential_changed")
        return stream.read(4097)


def _copy(directory: int, name: str, source: Path, uid: int, gid: int) -> None:
    if not name or len(name) > 64 or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in name):
        raise CredentialPreparationError("invalid_credential_name")
    descriptor = os.open(source, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= 4096:
            raise CredentialPreparationError("invalid_credential_input")
        value = stream.read(4097)
    if not 1 <= len(value) <= 4096:
        raise CredentialPreparationError("invalid_credential_input")
    previous = _existing(directory, name, uid, gid)
    if previous == value:
        return
    temporary = ".credential-" + secrets.token_hex(16)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400, dir_fd=directory)
    try:
        try:
            os.fchmod(descriptor, 0o400)
            if (os.getuid(), os.getgid()) != (uid, gid):
                os.fchown(descriptor, uid, gid)
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o400)
            ):
                raise CredentialPreparationError("unsafe_private_credential")
            remaining = memoryview(value)
            while remaining:
                written = os.write(descriptor, remaining)
                if written <= 0:
                    raise CredentialPreparationError("credential_write_failed")
                remaining = remaining[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        # A concurrent initializer shares the directory lock; reject external changes.
        if _existing(directory, name, uid, gid) != previous:
            raise CredentialPreparationError("private_credential_changed")
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=directory)


def prepare(directory: Path, inputs: dict[str, Path], *, uid: int = 10001, gid: int = 10001) -> None:
    """Create only the private child, credentials and spool; preserve all other state."""
    if os.name != "posix" or not directory.is_absolute() or ".." in directory.parts or not inputs:
        raise CredentialPreparationError("linux_absolute_private_directory_required")
    import fcntl

    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in directory.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        private = _directory(descriptor, directory.name, uid, gid)
        try:
            fcntl.flock(private, fcntl.LOCK_EX)
            credentials = _directory(private, "credentials", uid, gid)
            try:
                for name, source in inputs.items():
                    _copy(credentials, name, source, uid, gid)
            finally:
                os.close(credentials)
            os.close(_directory(private, "spool", uid, gid))
            os.fsync(private)
        finally:
            os.close(private)
    finally:
        os.close(descriptor)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--credential", action="append", required=True, metavar="NAME=INPUT_FILE")
    args = parser.parse_args(argv)
    try:
        pairs = [value.split("=", 1) for value in args.credential]
        if any(len(pair) != 2 for pair in pairs) or len({pair[0] for pair in pairs}) != len(pairs):
            raise CredentialPreparationError("invalid_credential_arguments")
        prepare(args.directory, {name: Path(path) for name, path in pairs})
        return 0
    except (OSError, ValueError, CredentialPreparationError):
        print("collector_private_state_preparation_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
