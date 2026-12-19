"""Exercise the actual preparation/validation functions with bounded synthetic archives."""

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "requirements/service-builds/busybox"
PREFIX = "aports-6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c/main/busybox/"


def shell_function(filename, name):
    text = (HELPERS / filename).read_text(encoding="utf-8")
    body = text.split(name + "() {\n", 1)[1].split("\n}\n", 1)[0]
    return name + "() {\n" + body + "\n}\n"


@pytest.mark.parametrize("mutation", ["bytes-float", "cap-float", "extra-field", "different-publisher"])
def test_source_transport_record_requires_exact_typed_official_pins(mutation):
    spec = importlib.util.spec_from_file_location("transport_image_pins", ROOT / "scripts/verify-image-pins.py")
    pins = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pins)
    manifest = json.loads((ROOT / "requirements/service-builds/manifest.json").read_bytes())
    record = manifest["components"]["busybox"]["source_transport"]
    if mutation == "bytes-float":
        record["bytes"] = float(record["bytes"])
    elif mutation == "cap-float":
        record["download_cap_bytes"] = float(record["download_cap_bytes"])
    elif mutation == "extra-field":
        record["allow_fallback"] = True
    else:
        record["url"] = "https://example.invalid/aports.tar.gz"
    with pytest.raises(ValueError, match="exact reviewed native inputs"):
        pins._check_busybox_inputs(ROOT, manifest, pins.inventory(ROOT))


@pytest.fixture
def archive_model(tmp_path):
    bash = "C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else shutil.which("bash")
    if not bash or not Path(bash).is_file():
        pytest.skip("Bash unavailable for the actual source preparation functions")
    helpers = tmp_path / "helpers"
    helpers.mkdir()
    names = [line[66:] for line in (HELPERS / "sources.sha256").read_text().splitlines()]
    assert len(names) == 86
    contents = {name: ("synthetic-source:" + name).encode() for name in names}
    (helpers / "sources.sha256").write_text(
        "".join(hashlib.sha256(contents[name]).hexdigest() + "  " + name + "\n" for name in names),
        encoding="utf-8", newline="\n")
    shutil.copyfile(HELPERS / "archive-paths.txt", helpers / "archive-paths.txt")

    def make_archive(mutation="valid", compact=False):
        path = tmp_path / (mutation + ("-compact" if compact else "-full") + ".tar.gz")
        records = [(PREFIX + name, data, tarfile.REGTYPE, "") for name, data in contents.items()]
        if mutation == "missing":
            records.pop()
        elif mutation == "duplicate":
            records.append(records[0])
        elif mutation == "extra":
            records.append((PREFIX + "unreviewed.patch", b"extra", tarfile.REGTYPE, ""))
        elif mutation == "traversal":
            records.append((PREFIX + "../escaped", b"escape", tarfile.REGTYPE, ""))
        elif mutation == "nested":
            records.append((PREFIX + "nested/extra.patch", b"extra", tarfile.REGTYPE, ""))
        elif mutation == "wrong-prefix":
            name, data, kind, link = records[0]
            records[0] = (name.replace("/main/busybox/", "/main/unreviewed/"), data, kind, link)
        elif mutation == "altered":
            name, _, kind, link = records[0]
            records[0] = (name, b"substituted source", kind, link)
        elif mutation in {"symlink", "hardlink"}:
            name, _, _, _ = records[0]
            kind = tarfile.SYMTYPE if mutation == "symlink" else tarfile.LNKTYPE
            records[0] = (name, b"", kind, PREFIX + "APKBUILD")
        if not compact:
            records.append((PREFIX.split("/main/")[0] + "/unrelated/sentinel.txt",
                            b"unrelated repository content", tarfile.REGTYPE, ""))
        with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
            for name, data, kind, link in records:
                member = tarfile.TarInfo(name)
                member.type, member.linkname, member.mode = kind, link, 0o644
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data) if member.isfile() else None)
        if mutation == "corrupt":
            path.write_bytes(path.read_bytes()[:50])
        return path

    def run(function_name, archive, *, destination="recipe", preexisting=False):
        work = tmp_path / (destination + "-work")
        work.mkdir()
        output = work / "recipe"
        compact = work / "compact.tar.gz"
        if preexisting:
            output.mkdir()
            (output / "unexpected.txt").write_text("stale output")
        function = shell_function("build.sh" if function_name == "prepare_aports_sources" else "install.sh",
                                  function_name)
        script = """set -eu
set -o pipefail
export LC_ALL=C
posix_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf '%s\\n' "$1"; fi
}
work=$(posix_path "$1")
helpers=$(posix_path "$2")
archive=$(posix_path "$3")
destination=$(posix_path "$4")
compact=$(posix_path "$5")
""" + function
        script += ("prepare_aports_sources \"$archive\" \"$destination\" \"$compact\"\n"
                   if function_name == "prepare_aports_sources" else "verify_compact_aports \"$archive\"\n")
        result = subprocess.run([bash, "--noprofile", "--norc", "-c", script, "test",
                                 str(work), str(helpers), str(archive), str(output), str(compact)],
                                capture_output=True, text=True, timeout=90)
        return result, output, compact

    return make_archive, run, contents


def test_selective_preparation_keeps_only_the_exact_source_and_is_stable(archive_model):
    make, run, contents = archive_model
    archive = make()
    first, directory, compact = run("prepare_aports_sources", archive)
    assert first.returncode == 0, first.stderr
    assert {path.name for path in directory.iterdir()} == set(contents)
    assert all(path.is_file() and not path.is_symlink() for path in directory.iterdir())
    assert all((directory / name).read_bytes() == data for name, data in contents.items())
    with tarfile.open(compact, "r:gz") as selected:
        assert {member.name for member in selected} == {PREFIX + name for name in contents}
    verified, _, _ = run("verify_compact_aports", compact, destination="validation")
    assert verified.returncode == 0, verified.stderr
    second, _, repeated = run("prepare_aports_sources", archive, destination="repeat")
    assert second.returncode == 0, second.stderr
    assert compact.read_bytes() == repeated.read_bytes()


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "extra", "traversal", "nested", "wrong-prefix",
                                      "altered", "symlink", "hardlink", "corrupt"])
def test_preparation_refuses_unreviewed_or_unsafe_selected_sources(archive_model, mutation):
    make, run, _ = archive_model
    result, output, compact = run("prepare_aports_sources", make(mutation))
    assert result.returncode != 0
    assert not compact.exists()
    if output.exists():
        assert not (output.parent / "escaped").exists()


def test_preparation_refuses_a_preexisting_output_tree(archive_model):
    make, run, _ = archive_model
    result, _, compact = run("prepare_aports_sources", make(), preexisting=True)
    assert result.returncode != 0
    assert not compact.exists()


def test_compact_archive_refuses_an_oversized_container_even_with_valid_members(archive_model):
    make, run, _ = archive_model
    archive = make(compact=True)
    archive.write_bytes(archive.read_bytes().ljust(1048577, b"\0"))
    result, _, _ = run("verify_compact_aports", archive)
    assert result.returncode != 0


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "extra", "traversal", "nested", "wrong-prefix",
                                      "altered", "symlink", "hardlink", "corrupt"])
def test_distributed_compact_archive_revalidates_all_members_types_and_hashes(archive_model, mutation):
    make, run, _ = archive_model
    result, _, _ = run("verify_compact_aports", make(mutation, compact=True))
    assert result.returncode != 0
