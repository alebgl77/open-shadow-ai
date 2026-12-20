"""Run source-bound krb5 physical tests with the existing test image and pinned Go tools."""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import os
import platform
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GO_REF = ("golang:1.27.5-alpine3.24@sha256:"
          "73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868")
INDEX_DIGEST = GO_REF.split("@")[1]
HELPER = "requirements/service-builds/krb5/build.sh"
TEST_MODULE = "tests/test_krb5_maintenance.py"
MAX_NODEIDS = 4096
NODE_PREFIX = TEST_MODULE + "::"
PRIVATE_RESULTS = {"collection": "/tmp/krb5-physical-proof/collection.json",
                   "junit": "/tmp/krb5-physical-proof/junit.xml"}
PYTEST_BOOTSTRAP = ("import os,sys; os.umask(0o077); "
                    "os.execv(sys.executable,[sys.executable,'-m','pytest',*sys.argv[1:]])")
LABEL = "io.shadai.krb5.physical-proof"
DEADLINE_SECONDS = 900
WORK_SECONDS = 870
MAX_CAPTURE = 2 * 1024 * 1024
MAX_TOOL_BYTES = 32 * 1024 * 1024
BINARIES = ("rename-directory", "rename-directory-barrier")
INDEX_MEDIA = {"application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST_MEDIA = {"application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json"}
BEGIN = b"// BEGIN_KRB5_RENAME_UTILITY\n"
END = b"// END_KRB5_RENAME_UTILITY\n"
NEEDLE = b"    _, _, errno := syscall.Syscall6(number, uintptr(oldFD), uintptr(unsafe.Pointer(oldBytes)),\n"
BARRIER_HELPER = r'''
func fixtureBarrier(stage string, channels ...chan os.Signal) {
    selected := false
    for _, value := range strings.Split(os.Getenv("SHADAI_KRB5_BARRIER_STAGE"), ",") {
        if value == stage { selected = true }
    }
    if !selected { return }
    name := os.Getenv("SHADAI_KRB5_RENAME_BARRIER")
    if name == "" { os.Exit(124) }
    name += "." + stage
    if err := os.WriteFile(name+".ready", []byte(strconv.Itoa(os.Getpid())+"\n"), 0600); err != nil { os.Exit(124) }
    observed := -1
    for {
        if len(channels) == 1 && len(channels[0]) != observed {
            observed = len(channels[0])
            if err := os.WriteFile(name+".notifications", []byte(strconv.Itoa(observed)+"\n"), 0600); err != nil { os.Exit(124) }
        }
        if _, err := os.Stat(name+".go"); err == nil { break } else if !errors.Is(err, os.ErrNotExist) { os.Exit(124) }
        runtime.Gosched()
    }
}
'''  # noqa: E501 -- preserve the reviewed Go helper bytes

BARRIER_TRANSFORMS = [
    ("func main() {\n", "after", '''    fixtureBarrier("before-notify")
    if os.Getenv("SHADAI_KRB5_TEST_IGNORE_LATER") == "yes" { signal.Ignore(syscall.SIGTERM) }
'''),
    ("    signal.Notify(notifications, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)\n", "after",
     '    fixtureBarrier("after-notify", notifications)\n'),
    ('''    t.observeNotification()
    if t.originalStatus != 0 {
        t.finishFailure(t.originalStatus)
    }
    t.mayHavePublished = true
''', "before", '    fixtureBarrier("before-publish", t.notifications)\n'),
    ('''    if renameNoReplace(workFD, "completed-output", outputFD, "out") != nil {
        t.finishFailure(125)
    }
''', "after", '    fixtureBarrier("after-publish", notifications)\n'),
    ("    // Exactly one final receive/default decision is the completion boundary.\n", "before",
     '    fixtureBarrier("before-decision", notifications)\n'),
    ("    // The failure is frozen. Notify stays active; later events queue or drop.\n", "after",
     '    fixtureBarrier("failure-frozen", t.notifications)\n'),
    ('        _, _ = syscall.Write(t.diagnosticFD, []byte("Owned krb5 publication cleanup refused\\n"))\n', "before",
     '        fixtureBarrier("before-diagnostic", t.notifications)\n'),
    ("func (t *transaction) revokeOwned() error {\n", "after", '    fixtureBarrier("before-revoke", t.notifications)\n'),  # noqa: E501
    ("        // Completion is committed. Notify stays active; later events queue or drop.\n", "after",
     '        fixtureBarrier("commit", notifications)\n'),
    ("    _, _, errno := syscall.Syscall6(number, uintptr(oldFD), uintptr(unsafe.Pointer(oldBytes)),\n", "before",
     '    fixtureBarrier("before-rename")\n'),
]

REQUIRED_APPLETS = {"ash", "awk", "env", "kill", "mkdir", "mv", "setsid", "sh", "sleep", "stat", "timeout"}


def require(condition, code):
    if not condition:
        raise ValueError(code)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return type(value) is str and re.fullmatch(r"sha256:[a-f0-9]{64}", value) is not None


def proof_hash():
    return sha256(regular_bytes(ROOT / "scripts/krb5-physical-proof.py", MAX_CAPTURE))


def barrier_transform_digest():
    value = {"helper": BARRIER_HELPER, "transforms": BARRIER_TRANSFORMS}
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                            allow_nan=False).encode("ascii"))


def barrier_source(source):
    require(type(BARRIER_HELPER) is str and BARRIER_HELPER.startswith("\n") and BARRIER_HELPER.endswith("\n"),
            "barrier_helper_shape_invalid")
    require(type(BARRIER_TRANSFORMS) is list and len(BARRIER_TRANSFORMS) == 10,
            "barrier_transform_inventory_invalid")
    require(b"fixtureBarrier(" not in source, "production_barrier_hook_forbidden")
    barrier = source
    applied = []
    for transform in BARRIER_TRANSFORMS:
        require(type(transform) is tuple and len(transform) == 3 and all(type(value) is str for value in transform),
                "barrier_transform_shape_invalid")
        needle, where, insert = transform
        require(where in {"before", "after"} and bool(needle) and bool(insert), "barrier_transform_position_invalid")
        needle, insert = needle.encode("utf-8"), insert.encode("utf-8")
        require(source.count(needle) == barrier.count(needle) == 1, "barrier_anchor_not_unique")
        replacement = insert + needle if where == "before" else needle + insert
        barrier = barrier.replace(needle, replacement, 1)
        applied.append((needle, replacement))
    helper = BARRIER_HELPER.encode("utf-8")
    require(barrier.count(END) == 1 and helper not in barrier, "barrier_helper_not_unique")
    barrier = barrier.replace(END, helper + END, 1)
    original = barrier.replace(helper + END, END, 1)
    for needle, replacement in reversed(applied):
        require(original.count(replacement) == 1, "barrier_reverse_anchor_not_unique")
        original = original.replace(replacement, needle, 1)
    require(original == source, "barrier_transform_changed_production_bytes")
    return barrier


def native_architecture():
    require(platform.system() == "Linux", "native_linux_required")
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    require(architecture is not None, "unsupported_native_architecture")
    return architecture


def source_bytes(root=ROOT):
    inventory = json.loads((root / "requirements/images.json").read_bytes())
    require(inventory["golang"] == {"reference": GO_REF, "role": "build-only"}, "go_inventory_drift")
    helper = (root / HELPER).read_bytes()
    require(b"\r" not in helper, "helper_requires_exact_lf")
    require(helper.count(BEGIN) == helper.count(END) == 1, "rename_markers_not_unique")
    start = helper.index(BEGIN)
    stop = helper.index(END) + len(END)
    require(start == 0 or helper[start - 1:start] == b"\n", "rename_begin_not_a_line")
    require(stop > start and helper.index(END) > start, "rename_markers_out_of_order")
    source = helper[start:stop]
    return helper, source, barrier_source(source)


def physical_families(root=ROOT):
    raw = regular_bytes(root / TEST_MODULE, MAX_CAPTURE)
    tree = ast.parse(raw)
    assignments = [node for node in ast.walk(tree) if isinstance(node, (ast.Assign, ast.AnnAssign))
                   and any(isinstance(target, ast.Name) and target.id == "PHYSICAL_FAMILIES"
                           for target in (node.targets if isinstance(node, ast.Assign) else [node.target]))]
    require(len(assignments) == 1 and assignments[0] in tree.body
            and isinstance(assignments[0], ast.Assign) and len(assignments[0].targets) == 1,
            "single_literal_physical_families_required")
    literal = assignments[0].value
    require(isinstance(literal, ast.Dict) and len(literal.keys) == 15, "physical_family_keys_invalid")
    families = ast.literal_eval(literal)
    require(type(families) is dict and set(families) == set("ABCDEFGHIJKLMNO"), "physical_family_keys_invalid")
    definitions = [node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and node.name.startswith("test_physical_")]
    require(bool(definitions) and len(definitions) == len(set(definitions)), "physical_functions_invalid")
    covered = set()
    for names in families.values():
        require(type(names) is list and 0 < len(names) <= MAX_NODEIDS
                and all(type(name) is str and re.fullmatch(r"test_physical_[A-Za-z0-9_]+", name) for name in names),
                "physical_family_names_invalid")
        require(len(names) == len(set(names)), "duplicate_function_in_physical_family")
        covered.update(names)
    require(covered == set(definitions), "physical_family_function_coverage_mismatch")
    return {"families": families, "test_sha256": sha256(raw)}, set(definitions)


def node_inventory(nodes, functions):
    require(type(nodes) is list and 0 < len(nodes) <= MAX_NODEIDS, "physical_node_count_invalid")
    identifiers = []
    names = set()
    for node in nodes:
        require(type(node) is dict and set(node) == {"nodeid", "originalname"}, "physical_node_record_invalid")
        identifier, name = node["nodeid"], node["originalname"]
        require(type(identifier) is str and 0 < len(identifier) <= 4096
                and all(32 <= ord(character) < 127 for character in identifier), "physical_node_characters_invalid")
        require(type(name) is str and name in functions and identifier.startswith(NODE_PREFIX)
                and identifier.count("::") == 1, "physical_node_origin_invalid")
        suffix = identifier[len(NODE_PREFIX):]
        require(suffix == name or (suffix.startswith(name + "[") and suffix.endswith("]")),
                "physical_node_name_invalid")
        identifiers.append(identifier)
        names.add(name)
    require(len(identifiers) == len(set(identifiers)), "duplicate_physical_node")
    require(names == functions, "collected_physical_function_coverage_mismatch")
    return sorted(identifiers)


def collection_record(nodes, family, functions, helper_hash, source_hash, script_hash, *, deselected=0):
    require(type(deselected) is int and deselected == 0, "physical_collection_deselected")
    node_inventory(nodes, functions)
    return {"schema": 1, **family, "helper_sha256": helper_hash, "source_sha256": source_hash,
            "proof_sha256": script_hash,
            "nodes": sorted(nodes, key=lambda node: node["nodeid"]), "deselected": deselected}


def read_collection(data, family, functions, helper_hash, source_hash, script_hash):
    require(len(data) <= MAX_CAPTURE, "physical_collection_too_large")
    record = json.loads(data)
    require(type(record) is dict and set(record) == {
        "schema", "families", "test_sha256", "helper_sha256", "source_sha256", "proof_sha256", "nodes", "deselected"},
        "physical_collection_shape_invalid")
    require(type(record["schema"]) is int and record["schema"] == 1
            and record["families"] == family["families"] and record["test_sha256"] == family["test_sha256"]
            and record["helper_sha256"] == helper_hash and record["source_sha256"] == source_hash,
            "physical_collection_source_mismatch")
    require(record["proof_sha256"] == script_hash, "physical_collection_proof_script_mismatch")
    require(type(record["deselected"]) is int and record["deselected"] == 0, "physical_collection_deselected")
    return record, node_inventory(record["nodes"], functions)


def require_identical_collection(actual, expected):
    require(actual == expected, "executed_collection_not_complete")


# These hooks are loaded only by the explicit container-side pytest command.
# No pytest import or test body runs during the host's source checks.
def pytest_addoption(parser):
    parser.addoption("--krb5-collection-out", default=None)
    parser.addoption("--krb5-expected-collection", default=None)


def pytest_configure(config):
    config._krb5_deselected = 0


def pytest_deselected(items):
    if items:
        items[0].config._krb5_deselected += len(items)


def pytest_collection_finish(session):
    config = session.config
    output = config.getoption("--krb5-collection-out")
    expected = config.getoption("--krb5-expected-collection")
    require(bool(output) != bool(expected) and bool(config.option.collectonly) == bool(output),
            "physical_collection_mode_invalid")
    require(str(config.rootpath) == "/test-context", "physical_pytest_rootdir_invalid")
    family, functions = physical_families()
    helper, source, _ = source_bytes()
    require(0 < len(session.items) <= MAX_NODEIDS, "complete_collection_count_invalid")
    nodes = []
    for item in session.items:
        require(str(item.path) == "/test-context/" + TEST_MODULE, "unexpected_collected_test_module")
        name = item.originalname
        if type(name) is str and name.startswith("test_physical_"):
            nodes.append({"nodeid": item.nodeid, "originalname": name})
            item.user_properties.append(("shadai_nodeid", item.nodeid))
        else:
            require(output is not None, "nonphysical_test_selected_for_execution")
    record = collection_record(nodes, family, functions, sha256(helper), sha256(source), proof_hash(),
                               deselected=config._krb5_deselected)
    if output:
        require(output == PRIVATE_RESULTS["collection"], "physical_collection_output_invalid")
        with Path(output).open("xb") as stream:
            stream.write(json.dumps(record, sort_keys=True).encode() + b"\n")
        Path(output).chmod(0o600)
    else:
        require(expected == PRIVATE_RESULTS["collection"], "physical_expected_collection_path_invalid")
        original, identifiers = read_collection(regular_bytes(Path(expected), MAX_CAPTURE), family, functions,
                                                sha256(helper), sha256(source), proof_hash())
        require_identical_collection(record, original)
        require(node_inventory(nodes, functions) == identifiers, "executed_collection_not_complete")
    config._krb5_source_identity = family, sha256(helper), sha256(source), proof_hash()


def pytest_sessionfinish(session, exitstatus):
    initial = getattr(session.config, "_krb5_source_identity", None)
    if initial is not None:
        helper, source, _ = source_bytes()
        require((physical_families()[0], sha256(helper), sha256(source), proof_hash()) == initial,
                "physical_source_changed_during_pytest")


def read_private_result(choice):
    require(choice in PRIVATE_RESULTS and os.getuid() == 10001, "private_result_reader_not_permitted")
    path = Path(PRIVATE_RESULTS[choice])
    parent = path.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700, "private_result_parent_invalid")
    info = path.lstat()
    require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) & 0o077 == 0,
            "private_result_owner_or_mode_invalid")
    return regular_bytes(path, MAX_CAPTURE)


def platform_identity(records, architecture):
    require(architecture in {"amd64", "arm64"}, "unsupported_native_architecture")
    require(type(records) is list, "go_index_manifest_list_required")

    def unique_raw_object(pairs):
        value = {}
        for key, entry in pairs:
            require(key not in value, "go_raw_manifest_invalid")
            value[key] = entry
        return value

    def validate_manifest(manifest, descriptor_media, manifest_media, config_media):
        require(type(manifest) is dict and type(manifest.get("schemaVersion")) is int
                and manifest["schemaVersion"] == 2, "go_native_manifest_missing")
        require(descriptor_media == manifest.get("mediaType") == manifest_media,
                "go_native_manifest_media_mismatch")
        require(type(manifest.get("config")) is dict and digest(manifest["config"].get("digest")),
                "go_config_digest_missing")
        require(manifest["config"].get("mediaType") == config_media, "go_config_media_mismatch")

    selected = []
    for record in records:
        require(type(record) is dict and type(record.get("Descriptor")) is dict, "go_manifest_record_invalid")
        descriptor = record["Descriptor"]
        target = descriptor.get("platform", {})
        require(type(target) is dict, "go_platform_record_invalid")
        if target.get("os") == "linux" and target.get("architecture") == architecture:
            require(target.get("variant", "") in ({"", "v8"} if architecture == "arm64" else {""}),
                    "go_platform_variant_invalid")
            require(descriptor.get("mediaType") in MANIFEST_MEDIA and digest(descriptor.get("digest")),
                    "go_platform_descriptor_invalid")
            representations = {"SchemaV2Manifest": ("application/vnd.docker.distribution.manifest.v2+json",
                                                     "application/vnd.docker.container.image.v1+json"),
                               "OCIManifest": ("application/vnd.oci.image.manifest.v1+json",
                                               "application/vnd.oci.image.config.v1+json")}
            present = set(record) & representations.keys()
            require(len(present) == 1 and set(record) <= {"Ref", "Descriptor", "Raw", *representations},
                    "go_native_manifest_representation_invalid")
            representation, = present
            manifest_media, config_media = representations[representation]
            manifest = record[representation]
            validate_manifest(manifest, descriptor["mediaType"], manifest_media, config_media)
            if "Raw" in record:
                require(type(record["Raw"]) is str, "go_raw_manifest_invalid")
                try:
                    raw = base64.b64decode(record["Raw"], validate=True)
                    decoded = json.loads(raw, object_pairs_hook=unique_raw_object,
                                         parse_constant=lambda _: require(False, "go_raw_manifest_invalid"))
                    validate_manifest(decoded, descriptor["mediaType"], manifest_media, config_media)
                    expanded_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                                                ensure_ascii=True, allow_nan=False)
                    decoded_bytes = json.dumps(decoded, sort_keys=True, separators=(",", ":"),
                                               ensure_ascii=True, allow_nan=False)
                except (TypeError, ValueError) as error:
                    raise ValueError("go_raw_manifest_invalid") from error
                require("sha256:" + sha256(raw) == descriptor["digest"] and decoded_bytes == expanded_bytes,
                        "go_raw_manifest_mismatch")
            selected.append((descriptor["digest"], manifest["config"]["digest"]))
    require(len(selected) == 1, "go_native_manifest_ambiguous")
    manifest_digest, config_digest = selected[0]
    require(len({INDEX_DIGEST, manifest_digest, config_digest}) == 3, "go_digest_roles_confused")
    return {"go_index_digest": INDEX_DIGEST, "go_platform_manifest_digest": manifest_digest,
            "go_config_digest": config_digest}


def image_identity(image, container, identity, architecture):
    """Accept only independently bound classic-config or containerd-index image IDs."""
    require(image.get("Os") == "linux" and image.get("Architecture") == architecture,
            "go_image_not_native_linux")
    require(type(image.get("RepoDigests")) is list and any(
        value in {"golang@" + INDEX_DIGEST, "docker.io/library/golang@" + INDEX_DIGEST}
        for value in image["RepoDigests"]), "go_source_index_not_bound")
    require(digest(image.get("Id")) and container.get("Image") == image["Id"], "go_container_image_mismatch")
    descriptor = image.get("Descriptor")
    native = container.get("ImageManifestDescriptor")
    if image["Id"] == identity["go_config_digest"]:
        # Classic image storage has no index descriptor. Its local ID is the
        # selected configuration obtained independently from the pinned index.
        require(descriptor is None and native is None, "classic_image_metadata_conflict")
        return "classic-config"
    require(image["Id"] == identity["go_index_digest"], "go_image_id_role_unknown")
    require(type(descriptor) is dict and descriptor.get("mediaType") in INDEX_MEDIA
            and descriptor.get("digest") == identity["go_index_digest"], "containerd_index_not_bound")
    require(type(native) is dict and native.get("mediaType") in MANIFEST_MEDIA
            and native.get("digest") == identity["go_platform_manifest_digest"],
            "containerd_native_manifest_not_bound")
    target = native.get("platform")
    require(type(target) is dict and target.get("os") == "linux" and target.get("architecture") == architecture,
            "containerd_manifest_not_native_linux")
    return "containerd-index"


def regular_bytes(path, maximum):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
            "bounded_single_regular_file_required")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require(file_identity(opened) == file_identity(before), "regular_file_changed_before_open")
        data = stream.read(maximum + 1)
        require(len(data) == before.st_size and file_stamp(os.fstat(stream.fileno())) == file_stamp(opened),
                "regular_file_changed_during_read")
    require(file_stamp(path.lstat()) == file_stamp(before), "regular_file_replaced_after_read")
    return data


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size)


def file_stamp(info):
    # Windows path/fd clock precision differs; each retained view must stay
    # stable, while device/inode/type/link-count/size agree across both views.
    return (*file_identity(info), info.st_mtime_ns, info.st_ctime_ns)


def elf_bytes(data, expected, *, static=False):
    require(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01", "native_elf64_little_endian_required")
    machine, = struct.unpack_from("<H", data, 18)
    require(machine == expected, "elf_machine_mismatch")
    if static:
        offset, = struct.unpack_from("<Q", data, 32)
        size, count = struct.unpack_from("<HH", data, 54)
        require(size >= 56 and 0 < count <= 128 and offset + size * count <= len(data), "elf_program_headers_invalid")
        require(all(struct.unpack_from("<I", data, offset + index * size)[0] != 3 for index in range(count)),
                "rename_binary_not_static")
    return sha256(data)


def elf_machine(path, expected, *, static=False):
    return elf_bytes(regular_bytes(path, MAX_TOOL_BYTES), expected, static=static)


def retain_compiled_binaries(work, tools, machine):
    require({path.name for path in work.iterdir()} == {*BINARIES, "home", "tmp", "cache"},
            "compiler_work_inventory_mismatch")
    hashes = {}
    for name in BINARIES:
        data = regular_bytes(work / name, MAX_TOOL_BYTES)
        hashes[name] = elf_bytes(data, machine, static=True)
        with (tools / name).open("xb") as stream:
            stream.write(data)
        (tools / name).chmod(0o500)
        require(sha256(regular_bytes(tools / name, MAX_TOOL_BYTES)) == hashes[name], "retained_binary_hash_mismatch")
    return hashes


def verify_tools(receipt_path):
    architecture = native_architecture()
    machine = {"amd64": 62, "arm64": 183}[architecture]
    require(os.getuid() == 10001, "ordinary_test_uid_required")
    helper, source, barrier = source_bytes()
    family, _ = physical_families()
    receipt = json.loads(receipt_path.read_bytes())
    expected = {"schema": 1, "helper_sha256": sha256(helper), "source_sha256": sha256(source),
                "barrier_source_sha256": sha256(barrier), "barrier_transform_sha256": barrier_transform_digest(),
                "machine": machine, "go_version": "go version go1.27.5 linux/" + architecture,
                "go_ref": GO_REF, "go_index_digest": INDEX_DIGEST,
                "proof_sha256": proof_hash(), "test_sha256": family["test_sha256"]}
    require(all(type(receipt.get(key)) is type(value) and receipt[key] == value for key, value in expected.items()),
            "mounted_tool_receipt_mismatch")
    roles = ("go_index_digest", "go_platform_manifest_digest", "go_config_digest")
    require(all(digest(receipt.get(key)) for key in roles) and len({receipt[key] for key in roles}) == 3,
            "mounted_go_identity_roles_confused")
    musl = "/lib/ld-musl-" + {"amd64": "x86_64", "arm64": "aarch64"}[architecture] + ".so.1"
    for field, name in (("binary_sha256", "/tools/rename-directory"),
                        ("barrier_binary_sha256", "/tools/rename-directory-barrier"),
                        ("busybox_sha256", "/bin/busybox"), ("musl_sha256", musl)):
        require(receipt.get(field) == elf_machine(Path(name), machine, static="binary" in field),
                "mounted_tool_hash_or_machine_mismatch")


def junit_summary(data, expected):
    require(type(expected) is list and 0 < len(expected) <= MAX_NODEIDS and len(expected) == len(set(expected)),
            "expected_physical_node_inventory_invalid")
    require(len(data) <= MAX_CAPTURE and b"<!" not in data, "junit_unbounded_or_extended")
    root = ET.fromstring(data)
    require(root.tag in {"testsuite", "testsuites"}, "junit_root_invalid")
    suites = list(root.iter("testsuite"))
    require(len(suites) == 1, "junit_suite_count_invalid")
    counts = {name: 0 for name in ("tests", "errors", "failures", "skipped")}
    for suite in suites:
        for name in counts:
            value = suite.get(name)
            require(type(value) is str and re.fullmatch(r"[0-9]+", value) is not None, "junit_count_invalid")
            counts[name] += int(value)
    cases = list(root.iter("testcase"))
    require(counts["tests"] == len(cases) == len(expected), "junit_incomplete_or_inconsistent")
    identifiers = []
    for case in cases:
        properties = [item for item in case.findall("./properties/property") if item.get("name") == "shadai_nodeid"]
        require(len(properties) == 1 and type(properties[0].get("value")) is str, "junit_node_identity_missing")
        identifiers.append(properties[0].get("value"))
    require(len(identifiers) == len(set(identifiers)) and set(identifiers) == set(expected),
            "junit_physical_node_inventory_mismatch")
    require(all(counts[name] == 0 for name in ("errors", "failures", "skipped"))
            and not any(True for _ in root.iter("skipped")) and not any(True for _ in root.iter("failure"))
            and not any(True for _ in root.iter("error")),
            "physical_tests_did_not_all_pass")
    return counts


class Docker:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.started = clock()
        self.work_deadline = self.started + WORK_SECONDS
        self.deadline = self.started + DEADLINE_SECONDS
        self.commands = []
        self.label = uuid.uuid4().hex
        self.containers = {}
        self.cleanup = []
        self.cancelled = False

    def run(self, *arguments, check=True, cleanup=False):
        deadline = self.deadline if cleanup else self.work_deadline
        require(self.clock() < deadline, "physical_proof_deadline")
        require(cleanup or not self.cancelled, "physical_proof_cancelled")
        command = ["docker", *arguments]
        record = {"argv": command}
        self.commands.append(record)
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(command, stdout=output, stderr=errors, start_new_session=True)
            try:
                while True:
                    require(cleanup or not self.cancelled, "physical_proof_cancelled")
                    require(os.fstat(output.fileno()).st_size <= MAX_CAPTURE
                            and os.fstat(errors.fileno()).st_size <= MAX_CAPTURE, "docker_capture_limit")
                    remaining = deadline - self.clock()
                    require(remaining > 0, "physical_proof_deadline")
                    try:
                        code = process.wait(timeout=min(0.05, remaining))
                        require(self.clock() < deadline, "physical_proof_deadline")
                        require(cleanup or not self.cancelled, "physical_proof_cancelled")
                        break
                    except subprocess.TimeoutExpired:
                        continue
            except BaseException:
                record["aborted"] = True
                try:
                    # The unreaped direct CLI leader reserves this session ID.
                    # Never signal its group after a successful wait reaped it.
                    if process.returncode is None:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait(timeout=max(0, self.deadline - self.clock()))
                except BaseException as error:
                    record["client_cleanup_error_type"] = type(error).__name__
                raise
            finally:
                output.seek(0)
                errors.seek(0)
                stdout, stderr = output.read(MAX_CAPTURE + 1), errors.read(MAX_CAPTURE + 1)
                record.update(returncode=process.returncode, stdout_base64=base64.b64encode(stdout).decode(),
                              stderr_base64=base64.b64encode(stderr).decode())
            require(len(stdout) <= MAX_CAPTURE and len(stderr) <= MAX_CAPTURE, "docker_capture_limit")
            require(not check or code == 0, "docker_command_failed")
            return stdout

    def inspect(self, kind, value, *, cleanup=False):
        records = json.loads(self.run(kind, "inspect", value, cleanup=cleanup))
        require(type(records) is list and len(records) == 1 and type(records[0]) is dict, "docker_inspect_invalid")
        return records[0]

    def owned(self, identifier, *, cleanup=False):
        require(type(identifier) is str and re.fullmatch(r"[a-f0-9]{64}", identifier) is not None,
                "full_container_id_required")
        detail = self.inspect("container", identifier, cleanup=cleanup)
        config = detail.get("Config")
        require(type(config) is dict and type(config.get("Labels")) is dict, "container_ownership_metadata_invalid")
        require(detail.get("Id") == identifier and config["Labels"].get(LABEL) == self.label,
                "container_ownership_mismatch")
        return detail

    def create(self, role, image, arguments):
        name = "shadai-krb5-" + role + "-" + self.label
        self.containers[name] = None
        identifier = self.run("create", "--name", name, "--label", LABEL + "=" + self.label,
                              "--pull", "never", "--network", "none", "--read-only", *arguments, image,
                              "sleep", str(DEADLINE_SECONDS)).decode("ascii").strip()
        require(re.fullmatch(r"[a-f0-9]{64}", identifier) is not None, "created_full_container_id_required")
        self.containers[name] = identifier
        self.owned(identifier)
        return identifier

    def stop(self, identifier, *, cleanup=False):
        detail = self.owned(identifier, cleanup=cleanup)
        require(type(detail.get("State")) is dict and type(detail["State"].get("Running")) is bool,
                "container_running_state_invalid")
        if detail["State"]["Running"]:
            self.run("container", "stop", "--time", "0", identifier, cleanup=cleanup)
        require(self.owned(identifier, cleanup=cleanup).get("State", {}).get("Running") is False,
                "container_failed_to_stop")

    def dispose(self):
        failed = False
        for name, identifier in reversed(list(self.containers.items())):
            try:
                if identifier is None:
                    identifier = self.inspect("container", name, cleanup=True)["Id"]
                self.stop(identifier, cleanup=True)
                self.owned(identifier, cleanup=True)
                self.run("container", "rm", identifier, cleanup=True)
                remaining = self.run("container", "ls", "--all", "--no-trunc", "--filter", "id=" + identifier,
                                     "--format", "{{.ID}}", cleanup=True)
                require(not remaining.strip(), "removed_container_still_present")
                self.cleanup.append({"id": identifier, "removed": True})
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                self.cleanup.append({"id": identifier, "removed": False, "error_type": type(error).__name__})
                failed = True
        require(not failed, "owned_container_cleanup_failed")


def bind(source, destination, readonly=True):
    require("," not in str(source), "mount_path_contains_comma")
    return ["--mount", f"type=bind,src={source},dst={destination}" + (",readonly" if readonly else "")]


def copy_file(docker, container, source, target):
    require(source in {"/bin/busybox", "/lib/ld-musl-x86_64.so.1", "/lib/ld-musl-aarch64.so.1"},
            "copy_requires_immutable_rootfs_tool")
    require(docker.owned(container).get("State", {}).get("Running") is True,
            "immutable_tool_copy_requires_live_compiler")
    docker.run("container", "cp", "-L", container + ":" + source, str(target))
    info = target.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= MAX_TOOL_BYTES,
            "extracted_tool_not_bounded_regular_file")
    target.chmod(0o500)


def perform(docker, test_image, scratch, report):
    architecture = native_architecture()
    machine = {"amd64": 62, "arm64": 183}[architecture]
    helper, source, barrier = source_bytes()
    family, functions = physical_families()
    script_hash = proof_hash()
    info = json.loads(docker.run("info", "--format", "{{json .}}"))
    engine_architectures = {"x86_64", "amd64"} if architecture == "amd64" else {"aarch64", "arm64"}
    require(info.get("OSType") == "linux" and info.get("Architecture") in engine_architectures,
            "docker_engine_not_native_linux")
    docker.run("pull", "--platform", "linux/" + architecture, GO_REF)
    identity = platform_identity(json.loads(docker.run("manifest", "inspect", "--verbose", GO_REF)), architecture)
    image = docker.inspect("image", GO_REF)
    test = docker.inspect("image", test_image)
    require(test.get("Id") == test_image and test.get("Os") == "linux"
            and test.get("Architecture") == architecture, "existing_test_image_not_native_exact_id")
    sources, work, tools = (scratch / name for name in ("source", "work", "tools"))
    for directory in (sources, work, tools):
        directory.mkdir(mode=0o700)
    for name in ("home", "tmp", "cache"):
        (work / name).mkdir(mode=0o700)
    (sources / "rename-directory.go").write_bytes(source)
    (sources / "rename-directory-barrier.go").write_bytes(barrier)
    compiler = docker.create("compile", GO_REF, ["--platform", "linux/" + architecture,
        "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "/bin/busybox",
        *bind(sources, "/source"), *bind(work, "/work", False)])
    compiler_detail = docker.owned(compiler)
    mode = image_identity(image, compiler_detail, identity, architecture)
    require(compiler_detail["Config"]["Cmd"] == ["sleep", str(DEADLINE_SECONDS)],
            "compiler_command_drift")
    docker.run("start", compiler)
    environment = ["/bin/busybox", "env", "-i", "PATH=/usr/local/go/bin:/usr/bin:/bin", "HOME=/work/home",
                   "TMPDIR=/work/tmp", "GOCACHE=/work/cache", "GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off",
                   "GOPROXY=off", "GOSUMDB=off", "GO111MODULE=off", "CGO_ENABLED=0", "GOMAXPROCS=2"]
    go_version = docker.run("exec", compiler, *environment, "/usr/local/go/bin/go", "version").decode("ascii").strip()
    require(go_version == "go version go1.27.5 linux/" + architecture, "actual_go_version_mismatch")
    for name in BINARIES:
        docker.run("exec", compiler, *environment, "/usr/local/go/bin/go", "build", "-p", "2", "-trimpath",
                   "-o", "/work/" + name, "/source/" + name + ".go")
    musl_name = "ld-musl-" + {"amd64": "x86_64", "arm64": "aarch64"}[architecture] + ".so.1"
    for source_path, basename in (("/bin/busybox", "busybox"), ("/lib/" + musl_name, musl_name)):
        copy_file(docker, compiler, source_path, tools / basename)
    docker.stop(compiler)
    require(image_identity(image, docker.owned(compiler), identity, architecture) == mode, "compiler_identity_drift")
    retain_compiled_binaries(work, tools, machine)
    receipt = {"schema": 1, "helper_sha256": sha256(helper), "source_sha256": sha256(source),
               "barrier_source_sha256": sha256(barrier), "barrier_transform_sha256": barrier_transform_digest(),
               "machine": machine, "go_version": go_version, "go_ref": GO_REF, **identity,
               "proof_sha256": script_hash, "test_sha256": family["test_sha256"]}
    for field, basename in (("binary_sha256", "rename-directory"),
                            ("barrier_binary_sha256", "rename-directory-barrier"),
                            ("busybox_sha256", "busybox"), ("musl_sha256", musl_name)):
        receipt[field] = elf_machine(tools / basename, machine, static="binary" in field)
        (tools / basename).chmod(0o555)
    receipt_path = tools / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8")
    receipt_path.chmod(0o444)
    # Only extracted tools and their receipt are mounted, never the compiler's
    # source, work directory, HOME, temporary files or module/build cache.
    mounts = bind(ROOT, "/test-context")
    for basename in ("rename-directory", "rename-directory-barrier", "receipt.json"):
        mounts += bind(tools / basename, "/tools/" + basename)
    mounts += bind(tools / "busybox", "/bin/busybox") + bind(tools / musl_name, "/lib/" + musl_name)
    tester = docker.create("test", test_image, ["--platform", "linux/" + architecture, "--user", "10001:10001",
        "--entrypoint", "/bin/busybox", "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777", *mounts])
    require(docker.owned(tester).get("Image") == test_image, "test_container_exact_image_mismatch")
    docker.run("start", tester)
    applets = set(docker.run("exec", tester, "/bin/busybox", "--list").decode("ascii").splitlines())
    require(REQUIRED_APPLETS <= applets, "production_busybox_applets_missing")
    docker.run("exec", tester, "/bin/busybox", "ash", "-n", "/test-context/" + HELPER)
    docker.run("exec", tester, "/usr/local/bin/python", "/test-context/scripts/krb5-physical-proof.py",
               "--verify-tools", "/tools/receipt.json")
    docker.run("exec", tester, "/usr/local/bin/python", "-c",
               "import os; from pathlib import Path; assert os.getuid()==10001; "
               "Path('/tmp/krb5-physical-proof').mkdir(mode=0o700)")
    pytest_command = ["exec", "--env", "SHADAI_KRB5_RENAME_UTILITY=/tools/rename-directory",
                      "--env", "SHADAI_KRB5_BARRIER_UTILITY=/tools/rename-directory-barrier",
                      "--env", "SHADAI_KRB5_TOOL_RECEIPT=/tools/receipt.json",
                      "--env", "PYTHONPATH=/test-context/scripts", "--env", "PYTEST_ADDOPTS=",
                      "--workdir", "/test-context", tester, "/usr/local/bin/python", "-c", PYTEST_BOOTSTRAP,
                      "-q", "-p", "no:cacheprovider", "-p", "krb5-physical-proof", "--rootdir", "/test-context",
                      "-o", "addopts="]
    docker.run(*pytest_command, "--collect-only", "/test-context/" + TEST_MODULE,
               "--krb5-collection-out", PRIVATE_RESULTS["collection"])
    result_reader = ["exec", tester, "/usr/local/bin/python", "/test-context/scripts/krb5-physical-proof.py",
                     "--read-private-result"]
    collection_data = docker.run(*result_reader, "collection")
    collection, identifiers = read_collection(collection_data, family, functions, sha256(helper), sha256(source),
                                              script_hash)
    report.update(expected_nodeids=identifiers, physical_families=family["families"],
                  test_sha256=family["test_sha256"], collection_sha256=sha256(collection_data),
                  collection=collection, proof_sha256=script_hash)
    docker.run(*pytest_command, *["/test-context/" + identifier for identifier in identifiers],
               "--krb5-expected-collection", PRIVATE_RESULTS["collection"],
               "--junitxml", PRIVATE_RESULTS["junit"], check=False)
    test_code = docker.commands[-1]["returncode"]
    junit_data = docker.run(*result_reader, "junit")
    report.update(junit_sha256=sha256(junit_data), junit_base64=base64.b64encode(junit_data).decode())
    summary = junit_summary(junit_data, identifiers)
    require(type(test_code) is int and test_code == 0, "physical_pytest_exit_failed")
    require(docker.owned(tester).get("Image") == test_image, "test_container_image_drift")
    require((ROOT / HELPER).read_bytes() == helper, "helper_changed_during_physical_proof")
    require(physical_families() == (family, functions), "test_source_changed_during_physical_proof")
    require(proof_hash() == script_hash, "proof_script_changed_during_physical_proof")
    report.update(tools=receipt, go_image_mode=mode, go_image_id=image["Id"], test_image_id=test_image,
                  junit=summary, junit_sha256=sha256(junit_data), junit_base64=base64.b64encode(junit_data).decode())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-image", help="Exact existing Compose test image sha256 ID")
    parser.add_argument("--output", type=Path, help="New private artifact directory")
    parser.add_argument("--check-source", action="store_true", help="Validate source and test transform without Docker")
    parser.add_argument("--verify-tools", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--read-private-result", choices=tuple(PRIVATE_RESULTS), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.check_source:
        helper, source, barrier = source_bytes()
        family, functions = physical_families()
        print(json.dumps({"helper_sha256": sha256(helper), "source_sha256": sha256(source),
                          "barrier_source_sha256": sha256(barrier),
                          "barrier_transform_sha256": barrier_transform_digest(),
                          "test_sha256": family["test_sha256"],
                          "physical_functions": sorted(functions)}, sort_keys=True))
        return 0
    if args.verify_tools is not None:
        verify_tools(args.verify_tools)
        return 0
    if args.read_private_result is not None:
        sys.stdout.buffer.write(read_private_result(args.read_private_result))
        return 0
    if not digest(args.test_image) or args.output is None:
        parser.error("--test-image and --output are required")
    native_architecture()
    output = args.output.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    docker = Docker()
    report = {"schema": 1, "status": "failed", "commands": docker.commands, "cleanup": docker.cleanup,
              "budget_seconds": DEADLINE_SECONDS, "ordinary_work_seconds": WORK_SECONDS}
    failed = False
    handlers = {}
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        handlers[signum] = signal.signal(signum, lambda _number, _frame: setattr(docker, "cancelled", True))
    try:
        with tempfile.TemporaryDirectory(prefix="shadai-krb5-physical-") as temporary:
            try:
                perform(docker, args.test_image, Path(temporary), report)
            except BaseException as error:
                failed = True
                report["error_type"] = type(error).__name__
            finally:
                try:
                    docker.dispose()
                except BaseException as error:
                    failed = True
                    report["cleanup_error_type"] = type(error).__name__
    except BaseException as error:
        failed = True
        report.setdefault("error_type", type(error).__name__)
    finally:
        failed = failed or docker.cancelled
        report["status"] = "failed" if failed else "passed"
        if "junit_base64" in report:
            (output / "junit.xml").write_bytes(base64.b64decode(report["junit_base64"], validate=True))
            (output / "junit.xml").chmod(0o600)
        (output / "receipt.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        (output / "receipt.json").chmod(0o600)
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
