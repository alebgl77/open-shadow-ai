"""Exercise the actual ephemeral key helper without compiling or installing ARM packages."""

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KEY_NAME = "shadai-busybox-ephemeral.rsa"


@pytest.mark.parametrize("directory", ["requirements/service-builds/busybox", "frontend/maintenance/busybox"])
def test_actual_key_helper_prepares_adjacent_public_key_before_signing_and_exports_only_public(directory, tmp_path):
    bash = "C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else shutil.which("bash")
    if not bash or not Path(bash).is_file():
        pytest.skip("Bash unavailable for the actual ephemeral signing key helper")
    text = (ROOT / directory / "build.sh").read_text(encoding="utf-8")
    body = text.split("prepare_signing_key() {\n", 1)[1].split("\n}\n", 1)[0]
    function = "prepare_signing_key() {\n" + body + "\n}\n"
    keydir = tmp_path / "private-tmpfs-model"
    keydir.mkdir(mode=0o700)
    output = tmp_path / "out"
    (output / "keys").mkdir(parents=True)
    payload = tmp_path / "payload"
    payload.write_bytes(b"bounded synthetic abuild signing input\n")
    trace = tmp_path / "trace.txt"
    script = """set -eu
set -o pipefail
export LC_ALL=C
posix_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf '%s\\n' "$1"; fi
}
keydir=$(posix_path "$1")
output=$(posix_path "$2")
payload=$(posix_path "$3")
trace=$(posix_path "$4")
""" + function + """
prepare_signing_key "$keydir" "$output"
export PACKAGER_PRIVKEY="$keydir/shadai-busybox-ephemeral.rsa"
abuild_sign() {
  test -f "$PACKAGER_PRIVKEY.pub"
  printf 'adjacent-public-key-ready\\n' >> "$trace"
  openssl pkey -pubin -in "$PACKAGER_PRIVKEY.pub" -noout
  printf 'abuild-sign:key-loaded\\n' >> "$trace"
  openssl dgst -sha256 -sign "$PACKAGER_PRIVKEY" -out "$payload.sig" "$payload"
  openssl dgst -sha256 -verify "$PACKAGER_PRIVKEY.pub" -signature "$payload.sig" "$payload" >/dev/null
  printf 'sign-verify:adjacent\\n' >> "$trace"
  openssl dgst -sha256 -verify "$output/keys/shadai-busybox-ephemeral.rsa.pub" \\
      -signature "$payload.sig" "$payload" >/dev/null
  printf 'sign-verify:exported\\n' >> "$trace"
}
abuild_sign
"""
    result = subprocess.run([bash, "--noprofile", "--norc", "-c", script, "test",
                             str(keydir), str(output), str(payload), str(trace)],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "" and "PRIVATE KEY" not in result.stderr
    assert trace.read_text(encoding="utf-8").splitlines() == [
        "adjacent-public-key-ready", "abuild-sign:key-loaded", "sign-verify:adjacent", "sign-verify:exported",
    ]
    private = keydir / KEY_NAME
    public = keydir / (KEY_NAME + ".pub")
    exported = output / "keys" / public.name
    assert {path.name for path in keydir.iterdir()} == {private.name, public.name}
    assert private.is_file() and not private.is_symlink()
    assert public.read_bytes() == exported.read_bytes()
    assert exported.read_bytes().splitlines()[0] == b"-----BEGIN PUBLIC KEY-----"
    assert [path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()] == [
        "keys/" + public.name,
    ]
    if os.name == "posix":
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
