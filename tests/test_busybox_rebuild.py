"""Exercise installer pipeline rejection through Bash; Alpine execution is qualified separately."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "requirements/service-builds/busybox"
PACKAGES = ("busybox", "busybox-binsh", "ssl_client")
SIGNER = ".SIGN.RSA.alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"


@pytest.fixture
def run_installer(tmp_path):
    bash = str(Path("C:/Program Files/Git/bin/bash.exe")) if os.name == "nt" else shutil.which("bash")
    if not bash or not Path(bash).is_file():
        pytest.skip("Bash unavailable for actual BusyBox installer pipeline checks")

    output = tmp_path / "output"
    output.mkdir()
    publisher = {}
    for line in (HELPERS / "inputs.lock").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        arch, digest, size, name, _ = line.split()
        if arch == "amd64" and name.startswith("publisher/"):
            publisher[Path(name).name] = (digest, int(size))
    assert set(publisher) == {f"{package}.apk" for package in PACKAGES}
    for name, (_, size) in publisher.items():
        (output / name).write_bytes(b"\0" * size)
    (output / "kind.txt").write_text("publisher\n", encoding="utf-8")
    (output / "packages.sha256").write_text(
        "".join(f"{publisher[package + '.apk'][0]}  {package}.apk\n" for package in PACKAGES),
        encoding="utf-8",
    )

    listings = {package: [] for package in PACKAGES}
    for line in (HELPERS / "package-paths.txt").read_text(encoding="utf-8").splitlines():
        package, mode, path = line.split(maxsplit=2)
        listings[package].append(f"{mode} root/root 0 2026-01-01 00:00 {path}\n")
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    for package, listing in listings.items():
        (fixtures / f"{package}.list").write_text("".join(listing), encoding="utf-8", newline="\n")

    shims = tmp_path / "shims"
    shims.mkdir()
    scripts = {
        "find": """#!/bin/sh
set -eu
if test "${2-}" = -mindepth && test "$BUSYBOX_LISTING_CASE" = unsafe-find-failure; then
    printf 'find:unsafe-exit:37\\n' >> "$BUSYBOX_TRACE"
    exit 37
fi
exec "$BUSYBOX_REAL_FIND" "$@"
""",
        "apk": """#!/bin/sh
set -eu
for argument do
    case "$argument" in
        add|info) printf 'apk:blocked:%s\\n' "$argument" >> "$BUSYBOX_TRACE"; exit 91 ;;
    esac
done
case "$1" in
    --print-arch) printf 'apk:print-arch\\n' >> "$BUSYBOX_TRACE"; printf 'x86_64\\n' ;;
    verify) printf 'apk:verify\\n' >> "$BUSYBOX_TRACE" ;;
    *) printf 'apk:unexpected\\n' >> "$BUSYBOX_TRACE"; exit 91 ;;
esac
""",
        "sha256sum": """#!/bin/sh
set -eu
test "$1" = -c || exit 92
printf 'sha256sum:check\\n' >> "$BUSYBOX_TRACE"
if test "$2" = -; then cat > /dev/null; fi
""",
        "tar": """#!/bin/sh
set -eu
package=${2##*/}
package=${package%.apk}
case "$1" in
    -tzf)
        printf 'tar:signer:%s\\n' "$package" >> "$BUSYBOX_TRACE"
        printf '%s\\n' "$BUSYBOX_SIGNER"
        if test "$BUSYBOX_LISTING_CASE" = signer-failure; then
            printf 'tar:signer-exit:37\\n' >> "$BUSYBOX_TRACE"
            exit 37
        fi
        ;;
    -tvzf)
        printf 'tar:listing:%s\\n' "$package" >> "$BUSYBOX_TRACE"
        cat "fixtures/$package.list"
        printf 'tar:valid-listing-emitted:%s\\n' "$package" >> "$BUSYBOX_TRACE"
        if test "$package" = busybox; then
            case "$BUSYBOX_LISTING_CASE" in
                evil-owner)
                    printf '%s\\n' '-rw-r--r-- evil/evil 0 2026-01-01 00:00 evil-owned'
                    printf 'tar:evil-owner-emitted\\n' >> "$BUSYBOX_TRACE"
                    ;;
                producer-failure)
                    printf 'tar:listing-exit:37\\n' >> "$BUSYBOX_TRACE"
                    exit 37
                    ;;
                valid|signer-failure|unsafe-find-failure) ;;
                *) exit 93 ;;
            esac
        fi
        printf 'tar:listing-exit:0\\n' >> "$BUSYBOX_TRACE"
        ;;
    -xOzf)
        if test "$3" = .PKGINFO; then
            printf 'tar:pkginfo:%s\\n' "$package" >> "$BUSYBOX_TRACE"
            printf 'intentional PKGINFO sentinel\\n' >&2
            exit 83
        fi
        printf 'tar:unexpected-extraction\\n' >> "$BUSYBOX_TRACE"
        exit 94
        ;;
    *) printf 'tar:unexpected\\n' >> "$BUSYBOX_TRACE"; exit 94 ;;
esac
""",
        "cp": """#!/bin/sh
printf 'cp:blocked\\n' >> "$BUSYBOX_TRACE"
exit 95
""",
    }
    for name, script in scripts.items():
        shim = shims / name
        shim.write_text(script, encoding="utf-8", newline="\n")
        shim.chmod(0o755)

    def run(listing_case):
        trace = tmp_path / "trace.txt"
        env = {
            **os.environ,
            "BUSYBOX_TRACE": trace.as_posix(),
            "BUSYBOX_SIGNER": SIGNER,
            "BUSYBOX_LISTING_CASE": listing_case,
            "BUSYBOX_INSTALLER": (HELPERS / "install.sh").as_posix(),
        }
        env.pop("BASH_ENV", None)
        env.pop("ENV", None)
        result = subprocess.run(
            [bash, "--noprofile", "--norc", "-c",
             'BUSYBOX_REAL_FIND=$(command -v find); export BUSYBOX_REAL_FIND; '
             'export PATH="$PWD/shims:$PATH"; exec "$BASH" "$BUSYBOX_INSTALLER" install "$PWD/output"'],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
        )
        assert trace.is_file(), (result.returncode, result.stdout, result.stderr)
        return result, trace.read_text(encoding="utf-8").splitlines()

    return run


def assert_archive_check_reached(trace):
    assert trace[:7] == [
        "apk:print-arch", *["sha256sum:check"] * 4, "apk:verify", "tar:signer:busybox",
    ]
    assert trace[7:9] == ["tar:listing:busybox", "tar:valid-listing-emitted:busybox"]
    assert not any(marker.startswith(("apk:blocked:", "cp:", "tar:unexpected")) for marker in trace)


@pytest.mark.parametrize("listing_case,ending", [
    ("evil-owner", ["tar:evil-owner-emitted", "tar:listing-exit:0"]),
    ("producer-failure", ["tar:listing-exit:37"]),
])
def test_installer_rejects_archive_listing_failure_before_metadata_or_install(run_installer, listing_case, ending):
    result, trace = run_installer(listing_case)
    assert result.returncode != 0, (result.stdout, result.stderr)
    assert_archive_check_reached(trace)
    assert trace[9:] == ending
    assert not any(marker.startswith("tar:pkginfo:") for marker in trace)
    assert "intentional PKGINFO sentinel" not in result.stderr


def test_installer_rejects_signer_listing_failure_before_payload_or_install(run_installer):
    result, trace = run_installer("signer-failure")
    assert result.returncode == 37, (result.stdout, result.stderr)
    assert trace == [
        "apk:print-arch", *["sha256sum:check"] * 4, "apk:verify", "tar:signer:busybox", "tar:signer-exit:37",
    ]
    assert "intentional PKGINFO sentinel" not in result.stderr


def test_installer_rejects_empty_unsafe_file_query_failure_before_package_checks(run_installer):
    result, trace = run_installer("unsafe-find-failure")
    assert result.returncode == 37, (result.stdout, result.stderr)
    assert trace == ["find:unsafe-exit:37"]
    assert result.stdout == ""
    assert "intentional PKGINFO sentinel" not in result.stderr


def test_installer_accepts_complete_listing_before_intentional_metadata_stop(run_installer):
    result, trace = run_installer("valid")
    assert result.returncode == 83, (result.stdout, result.stderr)
    assert_archive_check_reached(trace)
    assert trace[9:] == ["tar:listing-exit:0", "tar:pkginfo:busybox"]
    assert result.stderr == "intentional PKGINFO sentinel\n"
