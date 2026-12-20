"""Offline controls for the krb5 proof's source, Docker identity and result boundaries."""

import copy
import hashlib
import importlib.util
import json
import os
import stat
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("krb5_physical_proof", ROOT / "scripts/krb5-physical-proof.py")
PROOF = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROOF)
MANIFEST = "sha256:" + "a" * 64
CONFIG = "sha256:" + "b" * 64


def observed_oci_manifest_record():
    """Literal public Docker record from PR37 attempt 1; independent of retained artifacts."""
    record = {'Descriptor': {'digest': 'sha256:36cfc34f83827376c65008785f9be4be7928cfc9ac6c211f891b5380c15e4f5c',
                    'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                    'platform': {'architecture': 'amd64', 'os': 'linux'},
                    'size': 1921},
     'OCIManifest': {'annotations': {'com.docker.official-images.bashbrew.arch': 'amd64',
                                          'org.opencontainers.image.base.digest': (
                                              'sha256:0f49f331d9212aff11b932863be4eb01cdf962969aa86dab7d1ee21ac6f5f52b'),
                                     'org.opencontainers.image.base.name': 'alpine:3.24',
                                     'org.opencontainers.image.created': '2026-12-08T18:11:25Z',
                                     'org.opencontainers.image.revision': '6a281cfd65917e30ce60ab1398cf98e1e661c124',
                                     'org.opencontainers.image.source': 'https://github.com/docker-library/golang.git#6a281cfd65917e30ce60ab1398cf98e1e661c124:1.27/alpine3.24',
                                     'org.opencontainers.image.url': 'https://hub.docker.com/_/golang',
                                     'org.opencontainers.image.version': '1.27.5-alpine3.24'},
                     'config': {'digest': 'sha256:3eb57f1b6adebd88f6afa0ff32e7071071e3155c5bc6354b2997e993652b81dc',
                                'mediaType': 'application/vnd.oci.image.config.v1+json',
                                'size': 2192},
                     'layers': [{'digest': 'sha256:881fc932939efef04ca120ad44bbd2c0917851eb247aa4995428afb1e80ede17',
                                 'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip',
                                 'size': 3853673},
                                {'digest': 'sha256:72f614bf3966409bd2ca80488bd492f9bf3a8f2d66f7d1b4404ded9f7ca83924',
                                 'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip',
                                 'size': 244488},
                                {'digest': 'sha256:690722e8f1df5048295007d73ea58a54f9aa14d3b57620d0c399b4aea0e5ad19',
                                 'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip',
                                 'size': 71307713},
                                {'digest': 'sha256:9f2118ea6240aa9991ee11cc0aad94c98c666be58034065bbea453eef898e8ca',
                                 'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip',
                                 'size': 126},
                                {'digest': 'sha256:4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1',
                                 'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip',
                                 'size': 32}],
                     'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                     'schemaVersion': 2}}
    record['Ref'] = (
        'docker.io/library/golang:1.27.5-'
        'alpine3.24@sha256:36cfc34f83827376c65008785f9be4be7928cfc9ac6c211f891b5380c15e4f5c'
    )
    record['Raw'] = (
        'ewogICJzY2hlbWFWZXJzaW9uIjogMiwKICAibWVkaWFUeXBlIjogImFwcGxpY2F0aW9uL3ZuZC5vY2kuaW1hZ2UubWFuaWZl'
        'c3QudjEranNvbiIsCiAgImNvbmZpZyI6IHsKICAgICJtZWRpYVR5cGUiOiAiYXBwbGljYXRpb24vdm5kLm9jaS5pbWFnZS5j'
        'b25maWcudjEranNvbiIsCiAgICAiZGlnZXN0IjogInNoYTI1NjozZWI1N2YxYjZhZGViZDg4ZjZhZmEwZmYzMmU3MDcxMDcx'
        'ZTMxNTVjNWJjNjM1NGIyOTk3ZTk5MzY1MmI4MWRjIiwKICAgICJzaXplIjogMjE5MgogIH0sCiAgImxheWVycyI6IFsKICAg'
        'IHsKICAgICAgIm1lZGlhVHlwZSI6ICJhcHBsaWNhdGlvbi92bmQub2NpLmltYWdlLmxheWVyLnYxLnRhcitnemlwIiwKICAg'
        'ICAgImRpZ2VzdCI6ICJzaGEyNTY6ODgxZmM5MzI5MzllZmVmMDRjYTEyMGFkNDRiYmQyYzA5MTc4NTFlYjI0N2FhNDk5NTQy'
        'OGFmYjFlODBlZGUxNyIsCiAgICAgICJzaXplIjogMzg1MzY3MwogICAgfSwKICAgIHsKICAgICAgIm1lZGlhVHlwZSI6ICJh'
        'cHBsaWNhdGlvbi92bmQub2NpLmltYWdlLmxheWVyLnYxLnRhcitnemlwIiwKICAgICAgImRpZ2VzdCI6ICJzaGEyNTY6NzJm'
        'NjE0YmYzOTY2NDA5YmQyY2E4MDQ4OGJkNDkyZjliZjNhOGYyZDY2ZjdkMWI0NDA0ZGVkOWY3Y2E4MzkyNCIsCiAgICAgICJz'
        'aXplIjogMjQ0NDg4CiAgICB9LAogICAgewogICAgICAibWVkaWFUeXBlIjogImFwcGxpY2F0aW9uL3ZuZC5vY2kuaW1hZ2Uu'
        'bGF5ZXIudjEudGFyK2d6aXAiLAogICAgICAiZGlnZXN0IjogInNoYTI1Njo2OTA3MjJlOGYxZGY1MDQ4Mjk1MDA3ZDczZWE1'
        'OGE1NGY5YWExNGQzYjU3NjIwZDBjMzk5YjRhZWEwZTVhZDE5IiwKICAgICAgInNpemUiOiA3MTMwNzcxMwogICAgfSwKICAg'
        'IHsKICAgICAgIm1lZGlhVHlwZSI6ICJhcHBsaWNhdGlvbi92bmQub2NpLmltYWdlLmxheWVyLnYxLnRhcitnemlwIiwKICAg'
        'ICAgImRpZ2VzdCI6ICJzaGEyNTY6OWYyMTE4ZWE2MjQwYWE5OTkxZWUxMWNjMGFhZDk0Yzk4YzY2NmJlNTgwMzQwNjViYmVh'
        'NDUzZWVmODk4ZThjYSIsCiAgICAgICJzaXplIjogMTI2CiAgICB9LAogICAgewogICAgICAibWVkaWFUeXBlIjogImFwcGxp'
        'Y2F0aW9uL3ZuZC5vY2kuaW1hZ2UubGF5ZXIudjEudGFyK2d6aXAiLAogICAgICAiZGlnZXN0IjogInNoYTI1Njo0ZjRmYjcw'
        'MGVmNTQ0NjFjZmEwMjU3MWFlMGRiOWEwZGMxZTBjZGI1NTc3NDg0YTZkNzVlNjhkYzM4ZThhY2MxIiwKICAgICAgInNpemUi'
        'OiAzMgogICAgfQogIF0sCiAgImFubm90YXRpb25zIjogewogICAgImNvbS5kb2NrZXIub2ZmaWNpYWwtaW1hZ2VzLmJhc2hi'
        'cmV3LmFyY2giOiAiYW1kNjQiLAogICAgIm9yZy5vcGVuY29udGFpbmVycy5pbWFnZS5iYXNlLmRpZ2VzdCI6ICJzaGEyNTY6'
        'MGY0OWYzMzFkOTIxMmFmZjExYjkzMjg2M2JlNGViMDFjZGY5NjI5NjlhYTg2ZGFiN2QxZWUyMWFjNmY1ZjUyYiIsCiAgICAi'
        'b3JnLm9wZW5jb250YWluZXJzLmltYWdlLmJhc2UubmFtZSI6ICJhbHBpbmU6My4yNCIsCiAgICAib3JnLm9wZW5jb250YWlu'
        'ZXJzLmltYWdlLmNyZWF0ZWQiOiAiMjAyNi0xMi0wOFQxODoxMToyNVoiLAogICAgIm9yZy5vcGVuY29udGFpbmVycy5pbWFn'
        'ZS5yZXZpc2lvbiI6ICI2YTI4MWNmZDY1OTE3ZTMwY2U2MGFiMTM5OGNmOThlMWU2NjFjMTI0IiwKICAgICJvcmcub3BlbmNv'
        'bnRhaW5lcnMuaW1hZ2Uuc291cmNlIjogImh0dHBzOi8vZ2l0aHViLmNvbS9kb2NrZXItbGlicmFyeS9nb2xhbmcuZ2l0IzZh'
        'MjgxY2ZkNjU5MTdlMzBjZTYwYWIxMzk4Y2Y5OGUxZTY2MWMxMjQ6MS4yNy9hbHBpbmUzLjI0IiwKICAgICJvcmcub3BlbmNv'
        'bnRhaW5lcnMuaW1hZ2UudXJsIjogImh0dHBzOi8vaHViLmRvY2tlci5jb20vXy9nb2xhbmciLAogICAgIm9yZy5vcGVuY29u'
        'dGFpbmVycy5pbWFnZS52ZXJzaW9uIjogIjEuMjcuNS1hbHBpbmUzLjI0IgogIH0KfQ=='
    )
    return record


def test_observed_native_oci_manifest_preserves_all_three_identity_roles():
    record = observed_oci_manifest_record()
    snapshot = json.dumps(record, sort_keys=True, indent=2).encode() + b"\n"
    assert hashlib.sha256(snapshot).hexdigest() == (
        "5402be0b1926938839c0240c5adb4a8c193961f9f3d848319816782ef0f68a0d")
    assert PROOF.platform_identity([record], "amd64") == {
        "go_index_digest": PROOF.INDEX_DIGEST,
        "go_platform_manifest_digest": "sha256:36cfc34f83827376c65008785f9be4be7928cfc9ac6c211f891b5380c15e4f5c",
        "go_config_digest": "sha256:3eb57f1b6adebd88f6afa0ff32e7071071e3155c5bc6354b2997e993652b81dc",
    }


def manifest_records(architecture="amd64", representation="SchemaV2Manifest"):
    media, config_media = {
        "SchemaV2Manifest": ("application/vnd.docker.distribution.manifest.v2+json",
                             "application/vnd.docker.container.image.v1+json"),
        "OCIManifest": ("application/vnd.oci.image.manifest.v1+json", "application/vnd.oci.image.config.v1+json"),
    }[representation]
    return [{"Descriptor": {"mediaType": media, "digest": MANIFEST,
                             "platform": {"os": "linux", "architecture": architecture}},
             representation: {"schemaVersion": 2, "mediaType": media,
                              "config": {"mediaType": config_media, "digest": CONFIG}}}]


def docker_records(mode, architecture="amd64", representation="SchemaV2Manifest"):
    identity = PROOF.platform_identity(manifest_records(architecture, representation), architecture)
    image = {"Id": CONFIG, "Os": "linux", "Architecture": architecture,
             "RepoDigests": ["golang@" + PROOF.INDEX_DIGEST]}
    container = {"Image": CONFIG}
    if mode == "containerd-index":
        image.update(Id=PROOF.INDEX_DIGEST,
                     Descriptor={"mediaType": "application/vnd.oci.image.index.v1+json", "digest": PROOF.INDEX_DIGEST})
        container.update(Image=PROOF.INDEX_DIGEST,
                         ImageManifestDescriptor=manifest_records(architecture, representation)[0]["Descriptor"])
    return image, container, identity


@pytest.mark.parametrize("architecture", ["amd64", "arm64"])
@pytest.mark.parametrize("mode", ["classic-config", "containerd-index"])
@pytest.mark.parametrize("representation", ["SchemaV2Manifest", "OCIManifest"])
def test_each_closed_storage_mode_binds_distinct_index_native_manifest_and_configuration(
        architecture, mode, representation):
    image, container, identity = docker_records(mode, architecture, representation)
    assert PROOF.image_identity(image, container, identity, architecture) == mode
    assert identity == {"go_index_digest": PROOF.INDEX_DIGEST,
                        "go_platform_manifest_digest": MANIFEST, "go_config_digest": CONFIG}


@pytest.mark.parametrize("representation", ["SchemaV2Manifest", "OCIManifest"])
@pytest.mark.parametrize("defect", ["dual", "dual-null", "missing", "unknown", "extra-unknown", "not-object",
                                   "bool-schema", "string-schema", "float-schema", "descriptor-media",
                                   "body-media", "config-media", "malformed-platform", "malformed-config"])
def test_native_manifest_representation_and_media_contract_is_closed(representation, defect):
    records = manifest_records(representation=representation)
    record = records[0]
    manifest = record[representation]
    other = "OCIManifest" if representation == "SchemaV2Manifest" else "SchemaV2Manifest"
    if defect in {"dual", "dual-null"}:
        record[other] = copy.deepcopy(manifest) if defect == "dual" else None
    elif defect == "missing":
        record.pop(representation)
    elif defect == "unknown":
        record["UnknownManifest"] = record.pop(representation)
    elif defect == "extra-unknown":
        record["UnknownManifest"] = copy.deepcopy(manifest)
    elif defect == "not-object":
        record[representation] = []
    elif defect in {"bool-schema", "string-schema", "float-schema"}:
        manifest["schemaVersion"] = {"bool-schema": True, "string-schema": "2", "float-schema": 2.0}[defect]
    elif defect == "descriptor-media":
        record["Descriptor"]["mediaType"] = "application/vnd.oci.image.index.v1+json"
    elif defect == "body-media":
        manifest["mediaType"] = "application/vnd.oci.image.index.v1+json"
    elif defect == "config-media":
        manifest["config"]["mediaType"] = manifest["mediaType"]
    elif defect == "malformed-platform":
        record["Descriptor"]["platform"] = []
    else:
        manifest["config"] = []
    with pytest.raises(ValueError):
        PROOF.platform_identity(records, "amd64")


@pytest.mark.parametrize("defect", ["raw-type", "raw-base64", "raw-hash", "raw-json", "raw-body",
                                   "config-digest", "native-platform", "representation", "dual", "index-role"])
def test_observed_oci_record_refuses_malformed_ambiguous_or_unbound_identity(defect):
    record = observed_oci_manifest_record()
    if defect == "raw-type":
        record["Raw"] = None
    elif defect == "raw-base64":
        record["Raw"] += "!"
    elif defect == "raw-hash":
        record["Raw"] = PROOF.base64.b64encode(b"{}").decode()
    elif defect == "raw-json":
        raw = b"not json"
        record["Raw"] = PROOF.base64.b64encode(raw).decode()
        record["Descriptor"]["digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    elif defect == "raw-body":
        record["OCIManifest"]["annotations"]["org.opencontainers.image.version"] = "different"
    elif defect == "config-digest":
        record["OCIManifest"]["config"]["digest"] = CONFIG
    elif defect == "native-platform":
        record["Descriptor"]["platform"]["architecture"] = "arm64"
    elif defect == "representation":
        record["SchemaV2Manifest"] = record.pop("OCIManifest")
    elif defect == "dual":
        record["SchemaV2Manifest"] = copy.deepcopy(record["OCIManifest"])
    else:
        record["OCIManifest"]["config"]["digest"] = PROOF.INDEX_DIGEST
    with pytest.raises(ValueError):
        PROOF.platform_identity([record], "amd64")


def test_native_manifest_does_not_accept_an_unknown_architecture():
    with pytest.raises(ValueError, match="unsupported_native_architecture"):
        PROOF.platform_identity(manifest_records(), "mips64")


@pytest.mark.parametrize("defect", ["schema-float", "schema-exponent", "nested-bool-int", "nested-float-int",
                                   "duplicate-root", "duplicate-nested", "nan", "infinity", "negative-infinity"])
def test_hash_bound_raw_manifest_requires_unambiguous_json_and_preserves_nested_types(defect):
    record = observed_oci_manifest_record()
    manifest = record["OCIManifest"]
    if defect.startswith("nested-"):
        # A synthetic nested size=1 baseline makes Python's True == 1 weakness observable.
        manifest["layers"][0]["size"] = 1
    raw = json.dumps(manifest, separators=(",", ":")).encode()
    if defect in {"schema-float", "schema-exponent"}:
        needle = b'"schemaVersion":2}'
        replacement = b'"schemaVersion":2.0}' if defect == "schema-float" else b'"schemaVersion":2e0}'
    elif defect.startswith("nested-"):
        needle = b'"size":1}'
        replacement = b'"size":true}' if defect == "nested-bool-int" else b'"size":1.0}'
    elif defect == "duplicate-root":
        needle = b'"schemaVersion":2}'
        replacement = b'"schemaVersion":2,"schemaVersion":2}'
    elif defect == "duplicate-nested":
        needle = b'"size":2192}'
        replacement = b'"size":2192,"size":2192}'
    else:
        needle = b'"size":2192}'
        constant = {"nan": b"NaN", "infinity": b"Infinity", "negative-infinity": b"-Infinity"}[defect]
        replacement = b'"size":' + constant + b'}'
    assert raw.count(needle) == 1
    raw = raw.replace(needle, replacement, 1)
    record["Raw"] = PROOF.base64.b64encode(raw).decode()
    record["Descriptor"]["digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    assert type(manifest["schemaVersion"]) is int and manifest["schemaVersion"] == 2
    if defect.startswith("nested-"):
        assert type(manifest["layers"][0]["size"]) is int
    with pytest.raises(ValueError, match="go_raw_manifest_(invalid|mismatch)"):
        PROOF.platform_identity([record], "amd64")


@pytest.mark.parametrize("value", [float("nan"), object()])
def test_expanded_manifest_canonicalization_error_is_a_refusal(value):
    record = observed_oci_manifest_record()
    record["OCIManifest"]["layers"][0]["size"] = value
    with pytest.raises(ValueError, match="go_raw_manifest_invalid"):
        PROOF.platform_identity([record], "amd64")


@pytest.mark.parametrize("defect", ["duplicate", "wrong-os", "wrong-arch", "config-is-index", "config-is-manifest",
                                   "manifest-is-index", "missing-config", "wrong-media", "wrong-variant"])
def test_ambiguous_missing_or_confused_manifest_roles_are_refused(defect):
    records = manifest_records()
    descriptor, config = records[0]["Descriptor"], records[0]["SchemaV2Manifest"]["config"]
    if defect == "duplicate":
        records *= 2
    elif defect == "wrong-os":
        descriptor["platform"]["os"] = "windows"
    elif defect == "wrong-arch":
        descriptor["platform"]["architecture"] = "arm64"
    elif defect == "config-is-index":
        config["digest"] = PROOF.INDEX_DIGEST
    elif defect == "config-is-manifest":
        config["digest"] = MANIFEST
    elif defect == "manifest-is-index":
        descriptor["digest"] = PROOF.INDEX_DIGEST
    elif defect == "missing-config":
        config.clear()
    elif defect == "wrong-media":
        descriptor["mediaType"] = "application/vnd.oci.image.index.v1+json"
    else:
        descriptor["platform"]["variant"] = "v8"
    with pytest.raises(ValueError):
        PROOF.platform_identity(records, "amd64")


@pytest.mark.parametrize("mode", ["classic-config", "containerd-index"])
@pytest.mark.parametrize("defect", ["wrong-image", "wrong-native-os", "wrong-native-arch", "missing-source-pin",
                                   "descriptor-absent", "config-as-manifest", "index-as-manifest",
                                   "manifest-as-image", "wrong-manifest-arch", "unbound-descriptor"])
def test_storage_mode_is_never_guessed_from_interchangeable_digests(mode, defect):
    image, container, identity = docker_records(mode)
    if defect == "wrong-image":
        container["Image"] = "sha256:" + "c" * 64
    elif defect == "wrong-native-os":
        image["Os"] = "windows"
    elif defect == "wrong-native-arch":
        image["Architecture"] = "arm64"
    elif defect == "missing-source-pin":
        image["RepoDigests"] = ["golang@" + MANIFEST]
    elif defect == "descriptor-absent":
        if mode == "containerd-index":
            image.pop("Descriptor")
        else:
            image["Descriptor"] = {"digest": CONFIG}
    elif defect in {"config-as-manifest", "index-as-manifest"}:
        container["ImageManifestDescriptor"] = copy.deepcopy(manifest_records()[0]["Descriptor"])
        replacement = CONFIG if defect == "config-as-manifest" else PROOF.INDEX_DIGEST
        container["ImageManifestDescriptor"]["digest"] = replacement
    elif defect == "manifest-as-image":
        image["Id"] = container["Image"] = MANIFEST
    elif defect == "wrong-manifest-arch":
        container["ImageManifestDescriptor"] = copy.deepcopy(manifest_records("arm64")[0]["Descriptor"])
    else:
        image["Descriptor"] = {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": MANIFEST}
    with pytest.raises(ValueError):
        PROOF.image_identity(image, container, identity, "amd64")


def test_raw_source_and_the_test_only_insertion_reconstruct_production_exactly():
    helper, source, barrier = PROOF.source_bytes()
    assert helper == (ROOT / PROOF.HELPER).read_bytes()
    assert source == helper[helper.index(PROOF.BEGIN):helper.index(PROOF.END) + len(PROOF.END)]
    assert len(source) == 7927 and hashlib.sha256(source).hexdigest() == (
        "9097e0b237699a5e192219d540d59ef1b5ba91261dbabc5a839c63550cc50e00")
    assert len(barrier) == 9426 and hashlib.sha256(barrier).hexdigest() == (
        "0867f1a5e96f4fb4430cfa9b1f535577b83a95d38a062b65a2a22c1fb8fa28bd")
    helper_bytes = PROOF.BARRIER_HELPER.encode()
    original = barrier.replace(helper_bytes + PROOF.END, PROOF.END, 1)
    for needle, where, insert in reversed(PROOF.BARRIER_TRANSFORMS):
        needle, insert = needle.encode(), insert.encode()
        replacement = insert + needle if where == "before" else needle + insert
        assert original.count(replacement) == 1
        original = original.replace(replacement, needle, 1)
    assert original == source and barrier.count(helper_bytes) == 1
    assert barrier.count(PROOF.NEEDLE) == source.count(PROOF.NEEDLE) == 1


def test_barrier_digest_binds_the_exact_helper_order_positions_and_escape_bytes():
    canonical = json.dumps({"helper": PROOF.BARRIER_HELPER, "transforms": PROOF.BARRIER_TRANSFORMS},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    assert PROOF.barrier_transform_digest() == hashlib.sha256(canonical).hexdigest() == (
        "d4ce546c5bdeefd28490691c95c81b73dcf105b1abe22a6c1ee8d8dfdebeee5a")


@pytest.mark.parametrize("index", range(10))
@pytest.mark.parametrize("mutation", ["missing", "duplicate"])
def test_every_finalizer_barrier_anchor_must_be_unique_in_original_source(index, mutation):
    _, source, _ = PROOF.source_bytes()
    needle = PROOF.BARRIER_TRANSFORMS[index][0].encode()
    assert source.count(needle) == 1
    replacement = b"" if mutation == "missing" else needle * 2
    changed = source.replace(needle, replacement, 1)
    with pytest.raises(ValueError, match="anchor_not_unique"):
        PROOF.barrier_source(changed)


@pytest.mark.parametrize("mutation", ["sequential-collision", "invalid-position", "production-hook"])
def test_finalizer_barriers_reject_sequential_ambiguity_or_production_hooks(monkeypatch, mutation):
    _, source, _ = PROOF.source_bytes()
    transforms = copy.deepcopy(PROOF.BARRIER_TRANSFORMS)
    if mutation == "production-hook":
        source = source.replace(PROOF.END, b"// fixtureBarrier( forbidden\n" + PROOF.END, 1)
    else:
        needle, where, insert = transforms[0]
        if mutation == "sequential-collision":
            insert += transforms[1][0]
        else:
            where = "beside"
        transforms[0] = needle, where, insert
        monkeypatch.setattr(PROOF, "BARRIER_TRANSFORMS", transforms)
    with pytest.raises(ValueError):
        PROOF.barrier_source(source)


@pytest.mark.parametrize("defect", ["crlf", "duplicate-begin", "duplicate-end", "duplicate-syscall", "inline-begin"])
def test_source_extraction_refuses_nonliteral_or_ambiguous_markers(tmp_path, defect):
    helper, _, _ = PROOF.source_bytes()
    if defect == "crlf":
        helper = helper.replace(b"\n", b"\r\n")
    elif defect == "duplicate-begin":
        helper += PROOF.BEGIN
    elif defect == "duplicate-end":
        helper += PROOF.END
    elif defect == "duplicate-syscall":
        helper = helper.replace(PROOF.NEEDLE, PROOF.NEEDLE * 2)
    else:
        helper = helper.replace(PROOF.BEGIN, b"inline " + PROOF.BEGIN)
    (tmp_path / PROOF.HELPER).parent.mkdir(parents=True)
    (tmp_path / PROOF.HELPER).write_bytes(helper)
    (tmp_path / "requirements/images.json").write_text(json.dumps({
        "golang": {"reference": PROOF.GO_REF, "role": "build-only"}}))
    with pytest.raises(ValueError):
        PROOF.source_bytes(tmp_path)


def junit_for(identifiers):
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", tests=str(len(identifiers)), skipped="0", failures="0", errors="0")
    for identifier in identifiers:
        case = ET.SubElement(suite, "testcase", name=identifier.split("::")[1])
        properties = ET.SubElement(case, "properties")
        ET.SubElement(properties, "property", name="shadai_nodeid", value=identifier)
    return ET.tostring(root)


EXPECTED = [PROOF.NODE_PREFIX + "test_physical_one[a]", PROOF.NODE_PREFIX + "test_physical_one[b]"]


@pytest.mark.parametrize("defect", ["zero", "skip", "failure", "error", "inconsistent", "hidden-skip", "extended",
                                   "one-case-only", "duplicate", "extra", "missing-identity"])
def test_junit_accepts_only_positive_unskipped_successful_physical_execution(defect):
    good = junit_for(EXPECTED)
    assert PROOF.junit_summary(good, EXPECTED) == {"tests": 2, "skipped": 0, "failures": 0, "errors": 0}
    if defect == "zero":
        bad = junit_for([])
    elif defect in {"skip", "failure", "error"}:
        field = {"skip": b"skipped", "failure": b"failures", "error": b"errors"}[defect]
        bad = good.replace(field + b'="0"', field + b'="1"')
    elif defect == "inconsistent":
        bad = good.replace(b'tests="2"', b'tests="3"')
    elif defect == "hidden-skip":
        bad = good.replace(b"</testcase>", b"<skipped/></testcase>", 1)
    elif defect == "extended":
        bad = b'<!DOCTYPE testsuites>' + good
    elif defect == "one-case-only":
        bad = junit_for(EXPECTED[:1])
    elif defect == "duplicate":
        bad = junit_for([EXPECTED[0], EXPECTED[0]])
    elif defect == "extra":
        bad = junit_for([EXPECTED[0], PROOF.NODE_PREFIX + "test_physical_extra"])
    else:
        bad = good.replace(b'shadai_nodeid', b'other_identity', 1)
    with pytest.raises(ValueError):
        PROOF.junit_summary(bad, EXPECTED)


def test_static_native_elf_verification_rejects_an_interpreter(tmp_path):
    binary = bytearray(120)
    binary[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", binary, 18, 62)
    struct.pack_into("<Q", binary, 32, 64)
    struct.pack_into("<HH", binary, 54, 56, 1)
    path = tmp_path / "binary"
    path.write_bytes(binary)
    assert PROOF.elf_machine(path, 62, static=True) == hashlib.sha256(binary).hexdigest()
    struct.pack_into("<I", binary, 64, 3)
    path.write_bytes(binary)
    with pytest.raises(ValueError, match="not_static"):
        PROOF.elf_machine(path, 62, static=True)


def test_cli_help_and_source_only_check_require_no_docker():
    for arguments in (["--help"], ["--check-source"]):
        result = subprocess.run([sys.executable, str(ROOT / "scripts/krb5-physical-proof.py"), *arguments],
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr


def physical_source_tree(tmp_path, families=None):
    if families is None:
        families = {letter: ["test_physical_one"] for letter in "ABCDEFGHIJKLMNO"}
        families["G"].append("test_physical_two")
    raw = ("PHYSICAL_FAMILIES = " + repr(families) + "\n"
           "def test_physical_one(): pass\ndef test_physical_two(): pass\n").encode()
    path = tmp_path / PROOF.TEST_MODULE
    path.parent.mkdir(parents=True)
    path.write_bytes(raw)
    return path


def test_family_overlap_is_allowed_and_all_literal_physical_definitions_are_covered(tmp_path):
    physical_source_tree(tmp_path)
    family, functions = PROOF.physical_families(tmp_path)
    assert set(family["families"]) == set("ABCDEFGHIJKLMNO")
    assert functions == {"test_physical_one", "test_physical_two"}
    assert family["families"]["A"] == family["families"]["B"]


@pytest.mark.parametrize("defect", ["missing-family", "empty-family", "missing-function", "extra-function",
                                   "duplicate-assignment", "nonliteral", "duplicate-name", "duplicate-definition"])
def test_literal_family_inventory_refuses_incomplete_or_ambiguous_source(tmp_path, defect):
    path = physical_source_tree(tmp_path)
    raw = path.read_bytes()
    if defect == "missing-family":
        raw = raw.replace(b"'O': ['test_physical_one']", b"'P': ['test_physical_one']")
    elif defect == "empty-family":
        raw = raw.replace(b"'O': ['test_physical_one']", b"'O': []")
    elif defect == "missing-function":
        raw += b"def test_physical_terminal_cleanup(): pass\n"
    elif defect == "extra-function":
        raw = raw.replace(b"'O': ['test_physical_one']", b"'O': ['test_physical_absent']")
    elif defect == "duplicate-assignment":
        raw += b"PHYSICAL_FAMILIES = {}\n"
    elif defect == "nonliteral":
        raw = raw.replace(b"PHYSICAL_FAMILIES = {", b"PHYSICAL_FAMILIES = dict({").replace(b"}\n", b"})\n", 1)
    elif defect == "duplicate-name":
        raw = raw.replace(b"'O': ['test_physical_one']", b"'O': ['test_physical_one', 'test_physical_one']")
    else:
        raw += b"def test_physical_one(): pass\n"
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        PROOF.physical_families(tmp_path)


def inventory_fixture(tmp_path):
    physical_source_tree(tmp_path)
    family, functions = PROOF.physical_families(tmp_path)
    nodes = [{"nodeid": identifier, "originalname": "test_physical_one"} for identifier in EXPECTED]
    nodes.append({"nodeid": PROOF.NODE_PREFIX + "test_physical_two", "originalname": "test_physical_two"})
    hashes = ("c" * 64, "d" * 64, "e" * 64)
    record = PROOF.collection_record(nodes, family, functions, *hashes)
    return record, family, functions, hashes


@pytest.mark.parametrize("defect", ["missing-function", "extra", "duplicate", "deselected", "test-hash",
                                   "helper-hash", "proof-hash", "control-character", "wrong-prefix"])
def test_collection_source_identity_and_complete_function_inventory_are_required(tmp_path, defect):
    record, family, functions, hashes = inventory_fixture(tmp_path)
    if defect == "missing-function":
        record["nodes"].pop()
    elif defect == "extra":
        record["nodes"].append({"nodeid": PROOF.NODE_PREFIX + "test_physical_extra",
                                "originalname": "test_physical_extra"})
    elif defect == "duplicate":
        record["nodes"].append(record["nodes"][0])
    elif defect == "deselected":
        record["deselected"] = 1
    elif defect.endswith("hash"):
        field = {"test-hash": "test_sha256", "helper-hash": "helper_sha256", "proof-hash": "proof_sha256"}[defect]
        record[field] = "f" * 64
    elif defect == "control-character":
        record["nodes"][0]["nodeid"] += "\n"
    else:
        record["nodes"][0]["nodeid"] = "elsewhere/test.py::test_physical_one[a]"
    with pytest.raises(ValueError):
        PROOF.read_collection(json.dumps(record).encode(), family, functions, *hashes)


def test_removing_one_parameter_is_refused_even_when_every_family_function_remains(tmp_path):
    expected, family, functions, hashes = inventory_fixture(tmp_path)
    actual = copy.deepcopy(expected)
    actual["nodes"].pop(0)
    # Both original functions remain; merely checking family presence would pass.
    PROOF.read_collection(json.dumps(actual).encode(), family, functions, *hashes)
    with pytest.raises(ValueError, match="not_complete"):
        PROOF.require_identical_collection(actual, expected)
    with pytest.raises(ValueError):
        PROOF.junit_summary(junit_for([node["nodeid"] for node in actual["nodes"]]),
                            [node["nodeid"] for node in expected["nodes"]])


def test_collection_deselection_is_refused_before_any_inventory_is_written(tmp_path):
    record, family, functions, hashes = inventory_fixture(tmp_path)
    with pytest.raises(ValueError, match="deselected"):
        PROOF.collection_record(record["nodes"], family, functions, *hashes, deselected=1)


@pytest.mark.parametrize("defect", [None, "one-parameter-missing", "duplicate", "deselected", "source-mutation"])
def test_execution_plugin_checks_every_source_bound_parameter_and_attaches_canonical_junit_ids(
        tmp_path, monkeypatch, defect):
    expected, family, functions, _ = inventory_fixture(tmp_path)
    helper, source = b"source-bound-helper", b"source-bound-go"
    expected.update(helper_sha256=PROOF.sha256(helper), source_sha256=PROOF.sha256(source))
    nodes = copy.deepcopy(expected["nodes"])
    if defect == "one-parameter-missing":
        nodes.pop(0)
    elif defect == "duplicate":
        nodes.append(nodes[0])
    config = SimpleNamespace(rootpath="/test-context", option=SimpleNamespace(collectonly=False),
                             _krb5_deselected=1 if defect == "deselected" else 0)
    options = {"--krb5-collection-out": None, "--krb5-expected-collection": PROOF.PRIVATE_RESULTS["collection"]}
    config.getoption = options.__getitem__
    items = [SimpleNamespace(path="/test-context/" + PROOF.TEST_MODULE, originalname=node["originalname"],
                             nodeid=node["nodeid"], user_properties=[]) for node in nodes]
    session = SimpleNamespace(config=config, items=items)
    monkeypatch.setattr(PROOF, "physical_families", lambda: (family, functions))
    monkeypatch.setattr(PROOF, "source_bytes", lambda: (helper, source, b"test-barrier"))
    monkeypatch.setattr(PROOF, "proof_hash", lambda: expected["proof_sha256"])
    monkeypatch.setattr(PROOF, "regular_bytes", lambda *_: json.dumps(expected).encode())
    if defect in {"one-parameter-missing", "duplicate", "deselected"}:
        with pytest.raises(ValueError):
            PROOF.pytest_collection_finish(session)
    else:
        PROOF.pytest_collection_finish(session)
        assert all(item.user_properties == [("shadai_nodeid", item.nodeid)] for item in items)
        if defect == "source-mutation":
            monkeypatch.setattr(PROOF, "source_bytes", lambda: (helper + b"changed", source, b"test-barrier"))
            with pytest.raises(ValueError, match="source_changed"):
                PROOF.pytest_sessionfinish(session, 0)
        else:
            PROOF.pytest_sessionfinish(session, 0)


def static_elf():
    binary = bytearray(120)
    binary[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", binary, 18, 62)
    struct.pack_into("<Q", binary, 32, 64)
    struct.pack_into("<HH", binary, 54, 56, 1)
    return bytes(binary)


def compiler_work(tmp_path):
    work, tools = tmp_path / "work", tmp_path / "tools"
    work.mkdir()
    tools.mkdir()
    for name in ("home", "tmp", "cache"):
        (work / name).mkdir()
    for name in PROOF.BINARIES:
        (work / name).write_bytes(static_elf())
    return work, tools


def test_only_two_expected_bounded_static_host_binaries_are_retained(tmp_path):
    work, tools = compiler_work(tmp_path)
    hashes = PROOF.retain_compiled_binaries(work, tools, 62)
    assert set(hashes) == {path.name for path in tools.iterdir()} == set(PROOF.BINARIES)
    assert all(value == hashlib.sha256(static_elf()).hexdigest() for value in hashes.values())


@pytest.mark.parametrize("defect", ["missing", "extra", "directory", "hardlink", "symlink", "oversized", "wrong-elf"])
def test_mounted_compiler_outputs_require_exact_regular_single_link_native_files(tmp_path, monkeypatch, defect):
    work, tools = compiler_work(tmp_path)
    path = work / PROOF.BINARIES[0]
    if defect == "missing":
        path.unlink()
    elif defect == "extra":
        (work / "unexpected").write_bytes(b"extra")
    elif defect == "directory":
        path.unlink()
        path.mkdir()
    elif defect in {"hardlink", "symlink", "oversized"}:
        original = Path.lstat

        def altered(candidate):
            info = original(candidate)
            if candidate != path:
                return info
            return SimpleNamespace(st_mode=stat.S_IFLNK if defect == "symlink" else info.st_mode,
                                   st_nlink=2 if defect == "hardlink" else 1,
                                   st_size=PROOF.MAX_TOOL_BYTES + 1 if defect == "oversized" else info.st_size)

        monkeypatch.setattr(Path, "lstat", altered)
    else:
        path.write_bytes(b"not a native ELF")
    with pytest.raises(ValueError):
        PROOF.retain_compiled_binaries(work, tools, 62)


def test_docker_cp_refuses_any_mounted_work_or_tmpfs_path_before_a_cli_call(tmp_path):
    docker = SimpleNamespace(owned=lambda _: pytest.fail("must refuse before inspecting"))
    for path in ("/work/rename-directory", "/tmp/krb5-physical-proof/junit.xml"):
        with pytest.raises(ValueError, match="immutable_rootfs"):
            PROOF.copy_file(docker, "a" * 64, path, tmp_path / "output")


@pytest.mark.skipif(os.name != "posix", reason="POSIX child umask and ownership proof")
@pytest.mark.parametrize("inherited_mask", [0o022, 0o0000, 0o0777])
def test_real_pytest_report_is_private_at_creation_and_preserves_pid_and_argv(tmp_path, monkeypatch, inherited_mask):
    private = tmp_path / "private-report"
    private.mkdir(mode=0o700)
    assert stat.S_IMODE(private.lstat().st_mode) == 0o700
    report = private / "junit.xml"
    assert not report.exists() and not report.is_symlink()
    (private / "conftest.py").write_text(r'''
import builtins
import io
import json
import os
from pathlib import Path
import stat

import pytest

_target = str(Path(__file__).with_name("junit.xml"))
_observations = []
_builtin_open, _io_open = builtins.open, io.open

def _observe(original):
    def opened(file, *args, **kwargs):
        stream = original(file, *args, **kwargs)
        mode = args[0] if args else kwargs.get("mode", "r")
        if isinstance(file, (str, bytes, os.PathLike)) and os.fspath(file) == _target \
                and isinstance(mode, str) and any(value in mode for value in "wax+"):
            info = os.fstat(stream.fileno())
            _observations.append({"regular": stat.S_ISREG(info.st_mode), "nlink": info.st_nlink,
                                  "uid": info.st_uid, "mode": stat.S_IMODE(info.st_mode),
                                  "size": info.st_size})
        return stream
    return opened

builtins.open, io.open = _observe(_builtin_open), _observe(_io_open)

def pytest_addoption(parser):
    parser.addoption("--private-proof-value")

@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_sessionfinish():
    yield
    with _builtin_open(Path(__file__).with_name("opens.json"), "x", encoding="utf-8") as stream:
        json.dump(_observations, stream)
''', encoding="utf-8")
    test = private / "test_single.py"
    test.write_text('''
import json
import os
from pathlib import Path
import sys

def test_single(pytestconfig):
    data = {"pid": os.getpid(), "uid": os.geteuid(), "argv": sys.argv[1:],
            "value": pytestconfig.getoption("--private-proof-value")}
    with Path(__file__).with_name("body.json").open("x", encoding="utf-8") as stream:
        json.dump(data, stream)
''', encoding="utf-8")
    value = "one argument containing spaces and 'quotes'"
    arguments = [str(test), "-q", "-p", "no:cacheprovider", "--rootdir", str(private), "--confcutdir", str(private),
                 "-c", os.devnull, "-o", "addopts=", "--private-proof-value", value, "--junitxml", str(report)]
    environment = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTEST_ADDOPTS="",
                       PYTHONDONTWRITEBYTECODE="1")
    parent_mask_calls = []

    def forbidden_parent_umask(*arguments):
        parent_mask_calls.append(arguments)
        raise AssertionError("the parent process must never change its umask")

    monkeypatch.setattr(os, "umask", forbidden_parent_umask)
    process = subprocess.Popen([sys.executable, "-c", PROOF.PYTEST_BOOTSTRAP, *arguments], cwd=private,
                               env=environment, umask=inherited_mask, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    try:
        stdout, stderr = process.communicate(timeout=20)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)
    assert process.returncode == 0, (stdout, stderr)
    assert parent_mask_calls == []
    body = json.loads((private / "body.json").read_bytes())
    assert body == {"pid": process.pid, "uid": os.geteuid(), "argv": arguments, "value": value}
    observations = json.loads((private / "opens.json").read_bytes())
    assert observations == [{"regular": True, "nlink": 1, "uid": os.geteuid(), "mode": 0o600, "size": 0}]
    info = report.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
    assert stat.S_IMODE(info.st_mode) == 0o600
    xml = report.read_bytes()
    parsed = ET.fromstring(xml)
    suites = list(parsed.iter("testsuite"))
    assert len(suites) == 1 and len(list(parsed.iter("testcase"))) == 1
    assert {key: int(suites[0].get(key)) for key in ("tests", "errors", "failures", "skipped")} == {
        "tests": 1, "errors": 0, "failures": 0, "skipped": 0}
    monkeypatch.setattr(PROOF, "PRIVATE_RESULTS", {"collection": str(private / "collection.json"),
                                                "junit": str(report)})
    if os.getuid() == 10001:
        assert PROOF.read_private_result("junit") == xml
        report.chmod(0o644)  # Deliberate test-only corruption; production never repairs a permissive report.
        with pytest.raises(ValueError, match="private_result_owner_or_mode_invalid"):
            PROOF.read_private_result("junit")
        reader = "actual_uid10001_accepted_exact_xml_and_refused_0644"
    else:
        with pytest.raises(ValueError, match="private_result_reader_not_permitted"):
            PROOF.read_private_result("junit")
        reader = "different_uid_unit_branch_only"
    print("PRIVATE_REPORT_OBSERVATION " + json.dumps({"inherited_mask": oct(inherited_mask),
          "creation": observations[0], "child_pid": process.pid, "body": body, "exit_code": process.returncode,
          "xml_sha256": hashlib.sha256(xml).hexdigest(), "reader": reader, "parent_umask_calls": parent_mask_calls}))


@pytest.mark.parametrize("defect", [None, "owner", "mode", "choice", "parent-link"])
def test_private_result_reader_has_only_closed_paths_and_private_owner_checked_files(monkeypatch, defect):
    choice = "arbitrary" if defect == "choice" else "junit"
    monkeypatch.setattr(PROOF.os, "getuid", lambda: 10001, raising=False)
    def metadata(path):
        if str(path).replace("\\", "/") == "/tmp/krb5-physical-proof":
            mode = (stat.S_IFLNK if defect == "parent-link" else stat.S_IFDIR) | 0o700
            return SimpleNamespace(st_uid=10001, st_mode=mode)
        return SimpleNamespace(st_uid=10002 if defect == "owner" else 10001,
                               st_mode=stat.S_IFREG | (0o644 if defect == "mode" else 0o600))

    monkeypatch.setattr(Path, "lstat", metadata)
    reads = []

    def bounded(path, maximum):
        reads.append((str(path).replace("\\", "/"), maximum))
        return b"private-result"

    monkeypatch.setattr(PROOF, "regular_bytes", bounded)
    if defect is None:
        assert PROOF.read_private_result(choice) == b"private-result"
        assert reads == [(PROOF.PRIVATE_RESULTS[choice], PROOF.MAX_CAPTURE)]
    else:
        with pytest.raises(ValueError):
            PROOF.read_private_result(choice)
        assert reads == []


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now


def fake_daemon(monkeypatch, docker, clock, *, wrong_label=False, retain_after_remove=False):
    identifier = "1" * 64
    unrelated = "2" * 64
    state = {identifier: True, unrelated: True}
    calls = []

    def spawn(command, *, stdout, stderr, start_new_session):
        assert start_new_session is True
        calls.append(command)
        clock.now += 0.1
        arguments = command[1:]
        if arguments[:2] == ["container", "inspect"]:
            assert arguments[2] == identifier
            value = [{"Id": identifier, "Config": {"Labels": {
                PROOF.LABEL: "foreign" if wrong_label else docker.label}}, "State": {"Running": state[identifier]}}]
            stdout.write(json.dumps(value).encode())
        elif arguments[:2] == ["container", "stop"]:
            assert arguments[-1] == identifier
            state[identifier] = False
        elif arguments[:2] == ["container", "rm"]:
            assert arguments[-1] == identifier
            if not retain_after_remove:
                state.pop(identifier)
        elif arguments[:2] == ["container", "ls"]:
            assert "id=" + identifier in arguments
            if identifier in state:
                stdout.write((identifier + "\n").encode())
        else:
            pytest.fail("unexpected Docker command")
        return SimpleNamespace(returncode=0, wait=lambda **_: 0)

    monkeypatch.setattr(PROOF.subprocess, "Popen", spawn)
    docker.containers["owned"] = identifier
    return identifier, unrelated, state, calls


@pytest.mark.parametrize("cause", ["expired", "cancelled"])
def test_work_expiry_and_cancellation_leave_the_original_30_seconds_for_owned_cleanup(monkeypatch, cause):
    clock = Clock()
    docker = PROOF.Docker(clock=clock)
    identifier, unrelated, state, calls = fake_daemon(monkeypatch, docker, clock)
    clock.now = 870
    docker.cancelled = cause == "cancelled"
    if cause == "cancelled":
        clock.now = 869
    with pytest.raises(ValueError):
        docker.run("info")
    assert calls == []
    docker.dispose()
    assert docker.started == 0 and docker.work_deadline == 870 and docker.deadline == 900
    assert docker.cleanup == [{"id": identifier, "removed": True}]
    assert state == {unrelated: True}
    assert calls[-1][1:3] == ["container", "ls"]


@pytest.mark.parametrize("defect", ["foreign-label", "absence-not-confirmed", "cleanup-expired"])
def test_cleanup_never_claims_removal_without_current_ownership_and_confirmed_absence(monkeypatch, defect):
    clock = Clock()
    docker = PROOF.Docker(clock=clock)
    identifier, unrelated, state, calls = fake_daemon(
        monkeypatch, docker, clock, wrong_label=defect == "foreign-label",
        retain_after_remove=defect == "absence-not-confirmed")
    clock.now = 900 if defect == "cleanup-expired" else 870
    with pytest.raises(ValueError, match="cleanup_failed"):
        docker.dispose()
    assert docker.cleanup[0]["id"] == identifier and docker.cleanup[0]["removed"] is False
    assert unrelated in state
    if defect == "foreign-label":
        assert all(command[1:3] == ["container", "inspect"] for command in calls)
    if defect == "cleanup-expired":
        assert calls == []


@pytest.mark.parametrize("cause", ["deadline", "cancel"])
def test_running_cli_group_is_disposed_within_the_same_final_deadline(monkeypatch, cause):
    clock = Clock()
    docker = PROOF.Docker(clock=clock)
    clock.now = 869
    waits, killed = [], []
    process = SimpleNamespace(pid=123456, returncode=None)

    def wait(timeout):
        waits.append(timeout)
        if len(waits) == 1:
            clock.now = 870 if cause == "deadline" else 869.5
            docker.cancelled = cause == "cancel"
            raise subprocess.TimeoutExpired("docker", timeout)
        process.returncode = -9
        return -9

    process.wait = wait
    monkeypatch.setattr(PROOF.signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(PROOF.subprocess, "Popen", lambda *_, **__: process)
    monkeypatch.setattr(PROOF.os, "killpg", lambda pid, signum: killed.append((pid, signum)), raising=False)
    with pytest.raises(ValueError):
        docker.run("info")
    assert killed == [(process.pid, PROOF.signal.SIGKILL)]
    assert 0 < waits[-1] <= 30.5
    assert docker.deadline == 900 and docker.commands[-1]["aborted"] is True


def test_primary_refusal_and_secondary_cleanup_refusal_are_both_preserved(tmp_path, monkeypatch):
    output = tmp_path / "proof"

    class RefusedDocker:
        def __init__(self):
            self.commands, self.cleanup, self.cancelled = [], [], False

        def dispose(self):
            self.cleanup.append({"id": "1" * 64, "removed": False})
            raise OSError("synthetic cleanup refusal")

    def refuse(*_):
        raise ValueError("synthetic primary refusal")

    monkeypatch.setattr(PROOF, "Docker", RefusedDocker)
    monkeypatch.setattr(PROOF, "native_architecture", lambda: "amd64")
    monkeypatch.setattr(PROOF, "perform", refuse)
    monkeypatch.setattr(PROOF.signal, "SIGHUP", 1, raising=False)
    monkeypatch.setattr(PROOF.signal, "signal", lambda *_: None)
    assert PROOF.main(["--test-image", CONFIG, "--output", str(output)]) == 1
    report = json.loads((output / "receipt.json").read_bytes())
    assert report["status"] == "failed" and report["error_type"] == "ValueError"
    assert report["cleanup_error_type"] == "OSError"
    assert report["cleanup"] == [{"id": "1" * 64, "removed": False}]
