"""Native captured observations and adversarial complementary coverage contracts."""

import base64
import copy
import errno
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/component-scanner"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scan = load("scan-images")
components = load("component_scanner")
source = load("component_source")


@pytest.fixture
def postgres_16_15(monkeypatch):
    load_models().use_postgres_16_15(monkeypatch, components, source)


def test_updated_postgres_identity_requires_the_current_pinned_patch():
    with pytest.raises(ValueError, match="Complement component"):
        plan(capture("postgres", "current-amd64"))
    current = plan(load_models().capture("postgres"))
    assert "cpe:2.3:a:postgresql:postgresql:16.16:*:*:*:*:*:*:*" in [
        query for claim in current["components"] for query in claim["queries"]
    ]


def capture(service="postgres", arch="amd64"):
    return json.loads((FIXTURES / f"{service}-{arch}.json").read_text(encoding="utf-8"))


def plan(fixture):
    return components.partition(fixture["sbom"], service=fixture["capture"]["service"], package_key=scan.package_key)


@pytest.mark.parametrize("service,count", [("postgres", 3), ("node-exporter", 4), ("redis", 2)])
@pytest.mark.parametrize("arch", ["amd64", "arm64"])
@pytest.mark.usefixtures("postgres_16_15")
def test_actual_native_six_captures_preserve_observations_and_exact_native_inventory(service, count, arch):
    fixture = capture(service, arch)
    original = copy.deepcopy(fixture)
    partition = plan(fixture)
    assert sum(len(claim["queries"]) for claim in partition["components"]) == count
    for claim in partition["components"]:
        assert claim["original_package"] in fixture["sbom"]["packages"]
        assert claim["original_binary_file"] in fixture["sbom"]["files"]
        if claim["observed_unversioned"]:
            assert claim["original_package"]["versionInfo"] == "UNKNOWN"
            assert claim["binary_version_claim"] is None
            assert "@v" not in claim["queries"][0] and "shadai" not in claim["queries"][0]
    findings = scan.gate(fixture["trivy"], expected=partition["native"], complement=partition,
                         image_id=fixture["capture"]["image_config"], artifact="/input/layout",
                         platform=f"linux/{arch}")
    assert isinstance(findings, list)
    assert fixture == original


@pytest.mark.usefixtures("postgres_16_15")
def test_exact_nine_query_plan():
    queries = [query for service in ("postgres", "node-exporter", "redis")
               for claim in plan(capture(service))["components"] for query in claim["queries"]]
    assert queries == [
        "pkg:golang/github.com/tianon/gosu@1.19", "cpe:2.3:a:tianon:gosu:1.19:*:*:*:*:*:*:*",
        "cpe:2.3:a:postgresql:postgresql:16.15:*:*:*:*:*:*:*",
        "cpe:2.3:a:busybox:busybox:1.38.0:*:*:*:*:*:*:*",
        "pkg:golang/github.com/prometheus/node_exporter@1.12.1",
        "cpe:2.3:a:prometheus:node-exporter:1.12.1:*:*:*:*:*:*:*",
        "cpe:2.3:a:prometheus:node_exporter:1.12.1:*:*:*:*:*:*:*",
        "cpe:2.3:a:redislabs:redis:7.4.11:*:*:*:*:*:*:*",
        "cpe:2.3:a:redis:redis:7.4.11:*:*:*:*:*:*:*",
    ]


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "version", "path", "purl", "cpe", "file", "checksum",
                                     "disconnected", "unknown", "identityless", "unsupported"])
@pytest.mark.usefixtures("postgres_16_15")
def test_partition_refuses_incomplete_ambiguous_or_changed_captured_identity(mutation):
    fixture = capture()
    sbom = fixture["sbom"]
    claim = plan(fixture)["components"][0]
    package = next(p for p in sbom["packages"] if p["SPDXID"] == claim["spdx_id"])
    if mutation == "missing":
        sbom["packages"].remove(package)
    elif mutation == "duplicate":
        sbom["packages"].append(copy.deepcopy(package))
    elif mutation == "version":
        package["versionInfo"] = "1.19"
    elif mutation == "path":
        package["sourceInfo"] += "/wrong"
    elif mutation == "purl":
        package["externalRefs"][0]["referenceLocator"] += "@1.19"
    elif mutation == "cpe":
        package["externalRefs"][1]["referenceLocator"] += ":wrong"
    elif mutation == "file":
        next(f for f in sbom["files"] if f["fileName"] == "usr/local/bin/gosu")["fileName"] = "wrong"
    elif mutation == "checksum":
        next(f for f in sbom["files"] if f["fileName"] == "usr/local/bin/gosu")["checksums"] = []
    elif mutation == "disconnected":
        sbom["relationships"] = [r for r in sbom["relationships"] if not (
            r.get("relatedSpdxElement") == package["SPDXID"] and r["relationshipType"] == "CONTAINS")]
    else:
        p = copy.deepcopy(package)
        p["SPDXID"] += "-foreign"
        p["name"] = "foreign"
        p["externalRefs"] = [] if mutation == "identityless" else [
            {"referenceType": "purl", "referenceLocator": "pkg:npm/foreign@1.0" if mutation == "unsupported"
             else "pkg:golang/foreign"}]
        sbom["packages"].append(p)
        sbom["relationships"].append({"spdxElementId": components.DOCUMENT_ROOT,
                                      "relatedSpdxElement": p["SPDXID"], "relationshipType": "CONTAINS"})
    with pytest.raises(ValueError):
        plan(fixture)


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "path", "root", "id", "purl", "layer"])
@pytest.mark.usefixtures("postgres_16_15")
def test_trivy_unknown_exception_is_only_the_exact_original_main_module(mutation):
    fixture = capture()
    partition = plan(fixture)
    result = next(r for r in fixture["trivy"]["Results"] if r["Type"] == "gobinary")
    package = result["Packages"][0]
    if mutation == "missing":
        result["Packages"].remove(package)
    elif mutation == "duplicate":
        result["Packages"].append(copy.deepcopy(package))
    elif mutation == "path":
        result["Target"] += "/wrong"
    elif mutation == "root":
        package["Relationship"] = "direct"
    elif mutation == "id":
        package["ID"] += "@1.19"
    elif mutation == "purl":
        package["Identifier"]["PURL"] += "@1.19"
    elif mutation == "layer":
        package["Layer"]["Digest"] = "sha256:" + "0" * 64
    with pytest.raises(ValueError):
        scan.gate(fixture["trivy"], expected=partition["native"], complement=partition)


def source_inputs(fixture, directory):
    for name, text in fixture["source_inputs"].items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())


def bind(fixture, directory):
    predicate = fixture["provenance"][0]["statement"]["predicate"]
    return source.bind(predicate, service=fixture["capture"]["service"],
                       platform="linux/" + fixture["capture"]["architecture"], selected_manifest=fixture["manifest"],
                       root=directory, service_manifest=fixture["service_manifest"],
                       expected_source={"repository": "alebgl77/open-shadow-ai", "commit": fixture["capture"]["merge"]})


@pytest.mark.parametrize("service", ["postgres", "node-exporter"])
@pytest.mark.parametrize("arch", ["amd64", "arm64"])
@pytest.mark.usefixtures("postgres_16_15")
def test_actual_historical_native_full_graph_and_terminal_anchor(service, arch, tmp_path):
    fixture = capture(service, arch)
    source_inputs(fixture, tmp_path)
    proof = bind(fixture, tmp_path)
    assert proof["binary_version_claim"] is None
    assert proof["authenticated_provenance"] is False
    assert proof["recipe_sha256"] == fixture["service_manifest"]["files"][proof["recipe"]]


@pytest.mark.parametrize("service", ["postgres", "node-exporter"])
def test_actual_old_source_cannot_project_current_recipe(service):
    fixture = capture(service)
    fixture["service_manifest"] = json.loads((ROOT / "requirements/service-builds/manifest.json").read_text())
    with pytest.raises(ValueError, match="stale or different"):
        bind(fixture, ROOT)


@pytest.mark.parametrize("service", ["postgres", "node-exporter"])
@pytest.mark.usefixtures("postgres_16_15")
def test_actual_captured_native_recipe_and_locks_bind_matching_source_rootfs(service, tmp_path):
    fixture = capture(service, "current-amd64")
    source_inputs(fixture, tmp_path)
    proof = bind(fixture, tmp_path)
    partition = plan(fixture)
    documents = {"manifest": fixture["manifest"], "provenance": fixture["provenance"][0]}
    components.bind_components(partition, documents=documents, service=service, platform="linux/amd64", root=tmp_path,
                               service_manifest=fixture["service_manifest"], binder=source.bind,
                               expected_source={"commit": fixture["capture"]["merge"],
                                                "repository": "alebgl77/open-shadow-ai"})
    assert proof["binary_version_claim"] is None
    assert scan.gate(fixture["trivy"], expected=partition["native"], complement=partition,
                     image_id=fixture["capture"]["image_config"], platform="linux/amd64") == []
    for claim in partition["components"]:
        assert claim["source_proof_sha256"] == components.digest(claim["source_proof"])


def zlib_pg_model():
    """Synthetic updated graph over historical layer descriptors; not a native rebuild capture.

    The current recipe's compiler stage, Go environment and commands are projected onto the
    captured graph; the captured layer descriptors and the observed gosu module locks remain.
    """
    fixture = capture("postgres", "current-amd64")
    recipe = (ROOT / "deploy/service-builds/Dockerfile.postgres").read_bytes()
    fixture["service_manifest"] = json.loads((ROOT / "requirements/service-builds/manifest.json").read_bytes())
    predicate = fixture["provenance"][0]["statement"]["predicate"]
    metadata = predicate["runDetails"]["metadata"]["buildkit_metadata"]
    metadata["source"]["infos"][0]["data"] = base64.b64encode(recipe).decode()
    graph = source.expected_graph(recipe, (ROOT / ".dockerignore").read_bytes(), "linux/amd64", "gosu")
    load_models().project_current_graph(predicate, graph, "postgres")
    return fixture


def test_updated_postgres_zlib_graph_has_exact_readonly_build_edge_and_unchanged_gosu_smoke():
    fixture = zlib_pg_model()
    proof = bind(fixture, ROOT)
    graph = fixture["provenance"][0]["statement"]["predicate"]["buildDefinition"]["internalParameters"][
        "buildConfig"]["llbDefinition"]
    assert len(graph) == 20 and graph[18]["inputs"] == ["step11:0", "step14:0", "step17:0", "step7:0"]
    assert graph[18]["op"]["Op"]["exec"]["meta"]["env"] == source.PG_ENV
    assert "PG_VERSION=16.16" in source.PG_ENV
    compiler = next(line.split()[1] for line in (ROOT / "deploy/service-builds/Dockerfile.postgres").read_text()
                    .splitlines() if line.startswith("FROM golang:"))
    assert graph[3]["op"]["Op"]["exec"]["meta"]["env"] == source.go_environment(compiler)
    assert proof["rootfs_output"] == "step18:0" and proof["binary_version_claim"] is None


@pytest.mark.parametrize("mutation", ["missing-edge", "wrong-edge", "missing-mount", "write-mount", "selector",
    "input-bool", "input-float", "output-float", "readonly-int", "extra-mount", "command", "env", "source"])
def test_postgres_zlib_graph_refuses_missing_or_changed_package_flow(mutation):
    fixture = zlib_pg_model()
    predicate = fixture["provenance"][0]["statement"]["predicate"]
    graph = predicate["buildDefinition"]["internalParameters"]["buildConfig"]["llbDefinition"]
    final = graph[18]["op"]["Op"]["exec"]
    mount = final["mounts"][5]
    if mutation == "missing-edge":
        graph[18]["inputs"].pop()
    elif mutation == "wrong-edge":
        graph[18]["inputs"][2] = "step3:0"
    elif mutation == "missing-mount":
        final["mounts"].pop()
    elif mutation == "write-mount":
        mount["readonly"] = False
    elif mutation == "selector":
        mount["selector"] = "/foreign"
    elif mutation in {"input-bool", "input-float"}:
        if mutation == "input-bool":
            final["mounts"][1]["input"] = True  # Preserve True == 1 at the BusyBox input port.
        else:
            mount["input"] = 2.0
    elif mutation == "output-float":
        mount["output"] = -1.0
    elif mutation == "readonly-int":
        mount["readonly"] = 1
    elif mutation == "extra-mount":
        final["mounts"].append({"dest": "/foreign"})
    elif mutation == "command":
        final["meta"]["args"][-1] = final["meta"]["args"][-1].replace("--no-network", "--allow-untrusted")
    elif mutation == "env":
        final["meta"]["env"].append("UNREVIEWED=1")
    else:
        predicate["runDetails"]["metadata"]["buildkit_metadata"]["source"]["infos"][0]["data"] = ""
    with pytest.raises(ValueError):
        bind(fixture, ROOT)


def test_pre_zlib_postgres_capture_cannot_bind_the_updated_checkout():
    fixture = capture("postgres", "current-amd64")
    fixture["service_manifest"] = json.loads((ROOT / "requirements/service-builds/manifest.json").read_bytes())
    with pytest.raises(ValueError, match="stale or different"):
        bind(fixture, ROOT)


@pytest.mark.parametrize("mutation", ["decoy", "port", "output", "copy", "command", "environment", "mount",
                                     "terminal", "stack", "media", "ambiguous", "recipe", "source", "module",
                                     "prefix", "copy-stack", "copy-ambiguous", "extra-request", "extra-source",
                                     "node-identities"])
@pytest.mark.usefixtures("postgres_16_15")
def test_source_projection_refuses_decoys_wrong_dataflow_or_subject(mutation, tmp_path):
    fixture = capture()
    source_inputs(fixture, tmp_path)
    predicate = fixture["provenance"][0]["statement"]["predicate"]
    graph = predicate["buildDefinition"]["internalParameters"]["buildConfig"]["llbDefinition"]
    metadata = predicate["runDetails"]["metadata"]["buildkit_metadata"]
    if mutation == "decoy":
        graph.append(copy.deepcopy(graph[7]))
    elif mutation == "port":
        graph[8]["inputs"][1] = "step3:0"
    elif mutation == "output":
        graph[8]["op"]["Op"]["file"]["actions"][0]["output"] = -1
    elif mutation == "copy":
        graph[8]["op"]["Op"]["file"]["actions"][0]["Action"]["copy"]["src"] = "/out/foreign"
    elif mutation == "command":
        graph[7]["op"]["Op"]["exec"]["meta"]["args"][-1] += " && true"
    elif mutation == "environment":
        graph[7]["op"]["Op"]["exec"]["meta"]["env"].append("GOFLAGS=-mod=mod")
    elif mutation == "mount":
        graph[7]["op"]["Op"]["exec"]["mounts"].append({"dest": "/out"})
    elif mutation == "terminal":
        graph[-1]["inputs"] = ["step8:0"]
    elif mutation == "stack":
        metadata["layers"]["step12:0"][0][-1]["size"] += 1
    elif mutation == "media":
        metadata["layers"]["step12:0"][0][0]["mediaType"] = "application/foreign"
    elif mutation == "ambiguous":
        metadata["layers"]["step12:0"].append(copy.deepcopy(metadata["layers"]["step12:0"][0]))
    elif mutation == "recipe":
        metadata["source"]["infos"][0]["data"] = ""
    elif mutation == "source":
        metadata["vcs"]["revision"] = "0" * 40
    elif mutation == "module":
        (tmp_path / "requirements/service-builds/gosu/go.mod").write_text("foreign")
    elif mutation == "prefix":
        metadata["layers"]["step8:0"][0][0]["digest"] = "sha256:" + "0" * 64
    elif mutation == "copy-stack":
        metadata["layers"]["step9:0"][0].pop()
    elif mutation == "copy-ambiguous":
        metadata["layers"]["step8:0"].append(copy.deepcopy(metadata["layers"]["step8:0"][0]))
    elif mutation == "extra-request":
        predicate["buildDefinition"]["externalParameters"]["request"]["root"]["request"]["args"]["override"] = "foreign"
    elif mutation == "extra-source":
        metadata["source"]["infos"].append(copy.deepcopy(metadata["source"]["infos"][0]))
    elif mutation == "node-identities":
        mapping = predicate["buildDefinition"]["internalParameters"]["buildConfig"]["digestMapping"]
        mapping[next(iter(mapping))] = "step13"
    with pytest.raises(ValueError):
        bind(fixture, tmp_path)


def report(query, *, severity="High", fixed=True):
    if query.startswith("pkg:"):
        name, _, version = query[11:].rpartition("@")
        artifact = {"id": "literal-id", "name": name, "version": version, "purl": query, "cpes": []}
    else:
        artifact = {"id": "literal-id", "name": query.split(":")[4], "version": query.split(":")[5],
                    "purl": "", "cpes": [query]}
    return {"source": {"type": "purl" if query.startswith("pkg:") else "cpe", "target": query},
            "descriptor": {"name": "grype", "version": "0.124.0", "configuration": {},
                           "db": {"status": {}, "providers": {"public-model": {}}}},
            "matches": [{"artifact": artifact, "vulnerability": {"id": "CVE-public-test", "severity": severity,
                         "fix": {"versions": ["9.9.9"] if fixed else [], "state": "fixed" if fixed else "not-fixed"}}}]}


@pytest.mark.parametrize("query", ["pkg:golang/github.com/tianon/gosu@1.19",
                                 "cpe:2.3:a:postgresql:postgresql:16.15:*:*:*:*:*:*:*"])
@pytest.mark.parametrize("severity,blocks", [("High", True), ("Critical", True), ("Unknown", True), (None, True),
                                            ("future-value", True), ("Medium", False), ("Low", False)])
def test_both_query_types_gate_all_severe_fixable_findings_and_keep_medium(query, severity, blocks):
    value = report(query, severity=severity)
    original = copy.deepcopy(value)
    assert bool(components.validate_report(value, query=query, configuration={}, database_status={})) == blocks
    value["matches"][0]["vulnerability"]["fix"]["versions"] = []
    assert components.validate_report(value, query=query, configuration={}, database_status={}) == []
    value["matches"][0]["vulnerability"]["fix"]["versions"] = ["9.9.9"]
    assert value == original


@pytest.mark.parametrize("mutation", ["tool", "config", "db", "echo", "ignored", "missing", "name", "version",
                                     "purl", "duplicate", "fix"])
def test_complement_report_refuses_unbound_or_filtered_results(mutation):
    query = "pkg:golang/github.com/tianon/gosu@1.19"
    value = report(query)
    if mutation == "tool":
        value["descriptor"]["version"] = "0.120.0"
    elif mutation in {"config", "db"}:
        value["descriptor"]["configuration" if mutation == "config" else "db"] = {"changed": True}
    elif mutation == "echo":
        value["source"]["target"] += "0"
    elif mutation == "ignored":
        value["ignoredMatches"] = [{"reason": "hidden"}]
    elif mutation == "missing":
        value.pop("matches")
    elif mutation in {"name", "version", "purl"}:
        value["matches"][0]["artifact"][mutation] += "foreign"
    elif mutation == "duplicate":
        value["matches"].append(copy.deepcopy(value["matches"][0]))
    elif mutation == "fix":
        value["matches"][0]["vulnerability"]["fix"] = {}
    with pytest.raises(ValueError):
        components.validate_report(value, query=query, configuration={}, database_status={})


# These are synthetic exception-boundary tests, not native tool/DB observations.
errno_runtime = load("grype_runtime")


def filesystem_exception_diagnostic_value(detail=None):
    return {"schema": 1, "kind": "image-scan-failure", "status": "diagnostic-only", "accepted": False,
            "stage": "grype_prepare", "error_type": "GrypeRuntimeError", "code": "filesystem",
            "secondary": ["owned_cleanup_failed"], "prepare_phase": "update", "filesystem_reason": "syscall",
            "filesystem_exception": detail or {"family": "os_error", "errno": "not_found"}}


def filesystem_exception_diagnostic_error(detail=None):
    error = errno_runtime.GrypeRuntimeError("filesystem", filesystem_reason="syscall")
    error.prepare_phase = "update"
    error.filesystem_exception = detail or {"family": "os_error", "errno": "not_found"}
    error.add_note("owned_cleanup_failed")
    return error


def filesystem_exception_diagnostic_trace():
    trace = components.FailureDiagnostic()
    trace.grype_error_type = errno_runtime.GrypeRuntimeError
    trace.at("grype_prepare")
    return trace


def test_grype_filesystem_log_reuses_only_the_closed_diagnostic(tmp_path, capsys):
    error = filesystem_exception_diagnostic_error()
    error.add_note("private-note\n::error::injected")
    error.filename = "private-path"
    error.args = ("private-message",)
    filesystem_exception_diagnostic_trace().emit(tmp_path, error)
    report, = tmp_path.glob("*.failure.json")
    assert json.loads(report.read_bytes()) == filesystem_exception_diagnostic_value()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Image scan diagnostic: " + report.read_text(encoding="ascii")


def test_grype_filesystem_log_ignores_untrusted_detail_and_stays_quiet_outside_prepare(tmp_path, capsys):
    error = filesystem_exception_diagnostic_error({"family": "os_error", "errno": "private-message"})
    filesystem_exception_diagnostic_trace().emit(tmp_path, error)
    logged = capsys.readouterr().err
    assert "filesystem_exception" not in logged and "private-message" not in logged
    trace = filesystem_exception_diagnostic_trace()
    trace.at("grype_postcheck")
    trace.emit(tmp_path, error)
    assert capsys.readouterr().err == ""


def test_closed_diagnostic_log_preserves_the_unsigned_file(tmp_path, monkeypatch):
    def closed(_):
        raise BrokenPipeError()

    monkeypatch.setattr(components, "sys", SimpleNamespace(stderr=SimpleNamespace(write=closed)))
    filesystem_exception_diagnostic_trace().emit(tmp_path, filesystem_exception_diagnostic_error())
    report, = tmp_path.glob("*.failure.json")
    assert json.loads(report.read_bytes()) == filesystem_exception_diagnostic_value()


@pytest.mark.parametrize("family,category", [
    *(('os_error', category) for category in sorted(components.FAILURE_FILESYSTEM_ERRNOS)),
    ("tar_error", "unavailable"), ("unavailable", "unavailable"),
])
def test_filesystem_exception_diagnostic_accepts_only_fixed_pairs(family, category):
    value = filesystem_exception_diagnostic_value({"family": family, "errno": category})
    before = json.dumps(value, sort_keys=True)
    components.validate_failure_diagnostic(value)
    assert json.dumps(value, sort_keys=True) == before


@pytest.mark.parametrize("defect", ["missing-family", "missing-errno", "extra", "family-unknown",
    "errno-unknown", "family-bool", "errno-int", "tar-errno", "unavailable-errno", "null", "list"])
def test_filesystem_exception_diagnostic_rejects_malformed_nested_value(defect):
    detail = {"family": "os_error", "errno": "not_found"}
    if defect.startswith("missing-"):
        detail.pop(defect.removeprefix("missing-"))
    elif defect == "extra":
        detail["filename"] = "secret-canary"
    elif defect in {"family-unknown", "errno-unknown"}:
        detail[defect.split("-")[0]] = "secret-canary"
    elif defect == "family-bool":
        detail["family"] = True
    elif defect == "errno-int":
        detail["errno"] = 2
    elif defect.endswith("-errno"):
        detail["family"] = defect.removesuffix("-errno")
    else:
        detail = None if defect == "null" else []
    value = filesystem_exception_diagnostic_value()
    value["filesystem_exception"] = detail
    with pytest.raises(ValueError):
        components.validate_failure_diagnostic(value)


@pytest.mark.parametrize("defect", ["stage", "error_type", "code", "reason", "missing-reason",
                                    "missing-phase", "phase-null"])
def test_filesystem_exception_diagnostic_requires_preparation_syscall_context(defect, tmp_path):
    value = filesystem_exception_diagnostic_value()
    if defect == "stage":
        value.pop("prepare_phase")
        value["stage"] = "component_query"
    elif defect == "error_type":
        value.pop("prepare_phase")
        value.pop("filesystem_reason")
        value["error_type"] = "OSError"
    elif defect == "code":
        value.pop("filesystem_reason")
        value["code"] = "database"
    elif defect == "reason":
        value["filesystem_reason"] = "tree_nonregular"
    elif defect.startswith("missing-"):
        value.pop("filesystem_reason" if defect == "missing-reason" else "prepare_phase")
    else:
        value["prepare_phase"] = None
    with pytest.raises(ValueError):
        components.validate_failure_diagnostic(value)
    # The failure-only emitter omits an ineligible optional detail. It does not
    # discard or fabricate the already-valid primary summary.
    if defect == "phase-null":
        value.pop("prepare_phase")
    previous = {key: item for key, item in value.items() if key != "filesystem_exception"}
    components.validate_failure_diagnostic(previous)
    trace = filesystem_exception_diagnostic_trace()
    trace.first = {key: item for key, item in value.items()
                   if key not in {"schema", "kind", "status", "accepted", "secondary"}}
    trace.secondary.add("owned_cleanup_failed")
    trace.emit(tmp_path, ValueError("secret-canary"))
    path, = tmp_path.glob("*.failure.json")
    assert path.read_bytes() == (json.dumps(previous, sort_keys=True, separators=(",", ":")) + "\n").encode()


@pytest.mark.parametrize("order", list(itertools.permutations(("filesystem_exception", "stage", "prepare_phase",
                                                             "filesystem_reason"))))
@pytest.mark.parametrize("poison_field", ["stage", "error_type", "code", "prepare_phase", "filesystem_reason",
                                         "family", "errno"])
def test_filesystem_exception_diagnostic_all_keyorders_validate_types_before_context(order, poison_field):
    calls = []

    class Poison(str):
        def __eq__(self, other):
            calls.append("eq")
            raise AssertionError("private callback")

        def __hash__(self):
            calls.append("hash")
            raise AssertionError("private callback")

    value = filesystem_exception_diagnostic_value()
    target = value["filesystem_exception"] if poison_field in {"family", "errno"} else value
    target[poison_field] = Poison("secret-canary")
    ordered = {key: value[key] for key in order}
    ordered.update({key: item for key, item in value.items() if key not in order})
    with pytest.raises(ValueError):
        components.validate_failure_diagnostic(ordered)
    assert calls == []


@pytest.mark.parametrize("defect", ["dict-subclass", "string-key", "family-subclass", "errno-subclass"])
def test_filesystem_exception_diagnostic_poison_detail_is_omitted_without_callbacks(defect, tmp_path):
    calls = []

    class PoisonString(str):
        def __eq__(self, other):
            calls.append("eq")
            raise AssertionError("private callback")

        __hash__ = str.__hash__

    class PoisonDict(dict):
        def keys(self):
            calls.append("keys")
            raise AssertionError("private callback")

        def __iter__(self):
            calls.append("iter")
            raise AssertionError("private callback")

    detail = {"family": "os_error", "errno": "not_found"}
    if defect == "dict-subclass":
        detail = PoisonDict(detail)
    elif defect == "string-key":
        detail = {PoisonString("family"): "os_error", "errno": "not_found"}
    else:
        detail[defect.removesuffix("-subclass")] = PoisonString("secret-canary")
    trace = filesystem_exception_diagnostic_trace()
    trace.first = {key: item for key, item in filesystem_exception_diagnostic_value(detail).items()
                   if key not in {"schema", "kind", "status", "accepted", "secondary"}}
    trace.emit(tmp_path, filesystem_exception_diagnostic_error())
    path, = tmp_path.glob("*.failure.json")
    value = json.loads(path.read_bytes())
    assert "filesystem_exception" not in value and calls == []
    assert value["stage"] == "grype_prepare" and value["code"] == "filesystem"


def test_filesystem_exception_diagnostic_context_snapshot_survives_cleanup_and_never_exports_private_fields(
        tmp_path, monkeypatch):
    primary = FileNotFoundError("secret-message-canary")
    primary.errno = errno.ENOENT
    primary.filename = "secret-filename-canary"
    primary.winerror = "secret-winerror-canary"
    calls = []

    class Model:
        prepare_phase = "update"

        def prepare(self):
            calls.append("prepare")
            raise primary

        def cleanup(self):
            calls.append("cleanup")
            primary.errno = errno.EACCES

    monkeypatch.setattr(errno_runtime, "Runtime", lambda *args: Model())
    trace = filesystem_exception_diagnostic_trace()
    with pytest.raises(errno_runtime.GrypeRuntimeError) as raised:
        with trace.context(errno_runtime.prepared_grype(scratch_parent=tmp_path, manifest_path=tmp_path,
                                                       config_path=tmp_path, platform="linux/amd64")):
            pytest.fail("preparation refusal must not yield")
    assert raised.value.args == ("filesystem",) and calls == ["prepare", "cleanup"]
    assert trace.first["filesystem_exception"] == {"family": "os_error", "errno": "not_found"}
    raised.value.filesystem_exception["errno"] = "permission"
    trace.emit(tmp_path, raised.value)
    path, = tmp_path.glob("*.failure.json")
    raw = path.read_bytes()
    assert b"secret-" not in raw and len(raw) <= 2048
    assert json.loads(raw)["filesystem_exception"] == {"family": "os_error", "errno": "not_found"}


@pytest.mark.parametrize("kind", [KeyboardInterrupt, SystemExit])
def test_filesystem_exception_diagnostic_context_preserves_cancellation_identity_and_cleanup(
        tmp_path, monkeypatch, kind):
    primary = kind("secret-canary")
    calls = []

    class Model:
        prepare_phase = "update"

        def prepare(self):
            calls.append("prepare")
            raise primary

        def cleanup(self):
            calls.append("cleanup")

    monkeypatch.setattr(errno_runtime, "Runtime", lambda *args: Model())
    trace = filesystem_exception_diagnostic_trace()
    with pytest.raises(kind) as raised:
        with trace.context(errno_runtime.prepared_grype(scratch_parent=tmp_path, manifest_path=tmp_path,
                                                       config_path=tmp_path, platform="linux/amd64")):
            pytest.fail("cancellation must not yield")
    assert raised.value is primary and calls == ["prepare", "cleanup"]
    trace.emit(tmp_path, primary)
    path, = tmp_path.glob("*.failure.json")
    assert "filesystem_exception" not in json.loads(path.read_bytes())


@pytest.mark.parametrize("stage,phase", [("grype_prepare", None), ("component_query", None),
                                        ("component_query", "update")])
def test_filesystem_exception_diagnostic_capture_does_not_fabricate_eligible_context(stage, phase, tmp_path):
    error = filesystem_exception_diagnostic_error()
    error.prepare_phase = phase
    trace = filesystem_exception_diagnostic_trace()
    trace.at(stage)
    trace.emit(tmp_path, error)
    path, = tmp_path.glob("*.failure.json")
    value = json.loads(path.read_bytes())
    assert "filesystem_exception" not in value and "prepare_phase" not in value
    assert value["filesystem_reason"] == "syscall" and value["secondary"] == ["owned_cleanup_failed"]


def test_filesystem_exception_diagnostic_budget_omits_only_detail_preserving_primary_and_secondary(
        tmp_path, monkeypatch):
    original = json.dumps

    def budget_model(value, *args, **kwargs):
        rendered = original(value, *args, **kwargs)
        return rendered + " " * 2048 if "filesystem_exception" in value else rendered

    monkeypatch.setattr(components.json, "dumps", budget_model)
    trace = filesystem_exception_diagnostic_trace()
    trace.emit(tmp_path, filesystem_exception_diagnostic_error())
    path, = tmp_path.glob("*.failure.json")
    raw = path.read_bytes()
    previous = filesystem_exception_diagnostic_value()
    previous.pop("filesystem_exception")
    assert raw == (original(previous, sort_keys=True, separators=(",", ":")) + "\n").encode()
    assert len(raw) <= 2048


def test_filesystem_exception_diagnostic_context_with_untrusted_attribute_container_keeps_original_and_cleanup(
        tmp_path):
    from contextlib import contextmanager

    calls = []

    class PoisonAttributes(dict):
        def get(self, key, *args):
            if key == "__notes__":
                return []
            calls.append(key)
            raise AssertionError("private callback")

    primary = filesystem_exception_diagnostic_error()
    primary.__dict__ = PoisonAttributes(primary.__dict__)

    @contextmanager
    def context():
        try:
            yield None
        finally:
            calls.append("cleanup")

    trace = filesystem_exception_diagnostic_trace()
    with pytest.raises(errno_runtime.GrypeRuntimeError) as raised:
        with trace.context(context()):
            raise primary
    assert raised.value is primary and calls == ["cleanup"]
    assert trace.first == {"stage": "grype_prepare", "error_type": "GrypeRuntimeError", "code": "filesystem"}


def test_filesystem_exception_diagnostic_real_context_after_yield_omits_detail_and_preserves_conversion(
        tmp_path, monkeypatch):
    primary = FileNotFoundError("secret-canary")
    primary.errno = errno.ENOENT
    calls = []

    class Model:
        prepare_phase = None

        def prepare(self):
            calls.append("prepare")

        def cleanup(self):
            calls.append("cleanup")

    monkeypatch.setattr(errno_runtime, "Runtime", lambda *args: Model())
    trace = filesystem_exception_diagnostic_trace()
    with pytest.raises(errno_runtime.GrypeRuntimeError) as raised:
        with trace.context(errno_runtime.prepared_grype(scratch_parent=tmp_path, manifest_path=tmp_path,
                                                       config_path=tmp_path, platform="linux/amd64")):
            raise primary
    assert raised.value.args == ("filesystem",) and raised.value.prepare_phase is None
    assert calls == ["prepare", "cleanup"]
    trace.emit(tmp_path, raised.value)
    path, = tmp_path.glob("*.failure.json")
    value = json.loads(path.read_bytes())
    assert value["error_type"] == "FileNotFoundError"
    assert "filesystem_exception" not in value and "prepare_phase" not in value


def status_diagnostic_value():
    raw = b'{"schemaVersion":"v6.1.11","valid":false,"error":"database invalid"}'
    return {"schema": 1, "kind": "image-scan-failure", "status": "diagnostic-only", "accepted": False,
            "stage": "grype_prepare", "error_type": "GrypeRuntimeError", "code": "nonzero",
            "secondary": ["owned_cleanup_failed"], "prepare_phase": "status",
            "grype_status": errno_runtime.summarize_status(7, raw)}


def status_diagnostic_error():
    error = errno_runtime.GrypeRuntimeError("nonzero")
    error.prepare_phase = "status"
    error.grype_status = status_diagnostic_value()["grype_status"]
    error.add_note("owned_cleanup_failed")
    return error


@pytest.mark.parametrize("parse", ["empty", "oversize", "invalid_json", "unexpected_shape", "status"])
def test_status_diagnostic_schema_accepts_only_closed_projection_without_mutation(parse):
    value = status_diagnostic_value()
    if parse != "status":
        value["grype_status"] = {key: item for key, item in value["grype_status"].items()
                                 if key in {"returncode", "stdout_bytes", "stdout_sha256", "parse"}}
    value["grype_status"]["parse"] = parse
    before = copy.deepcopy(value)
    components.validate_failure_diagnostic(value)
    assert value == before
    value.pop("grype_status")
    components.validate_failure_diagnostic(value)


@pytest.mark.parametrize("field,bad", [
    ("returncode", True), ("returncode", 0), ("returncode", -65), ("returncode", 256), ("returncode", "7"),
    ("stdout_bytes", True), ("stdout_bytes", -1), ("stdout_bytes", 1024 * 1024 + 1),
    ("stdout_sha256", "A" * 64), ("stdout_sha256", "a" * 63), ("stdout_sha256", 1),
    ("parse", "unknown"), ("parse", None), ("valid", 0), ("valid", "false"),
    ("schema_version", ""), ("schema_version", "a" * 33), ("schema_version", "é"),
    ("schema_version", "a/b"), ("schema_version", 6),
    ("built", "2026-10-07T00:00:00"), ("built", "2026-10-07T00:00:00+01:00"),
    ("built", "x" * 41), ("built", 0), ("built", "bad"),
    ("error", "x" * 81), ("error", False), ("error_truncated", 0), ("filename", "private-canary"),
])
def test_status_diagnostic_schema_rejects_malformed_closed_fields(field, bad):
    value = status_diagnostic_value()
    value["grype_status"][field] = bad
    with pytest.raises(ValueError):
        components.validate_failure_diagnostic(value)


@pytest.mark.parametrize("field", ["returncode", "stdout_bytes", "stdout_sha256", "parse", "valid",
                                  "error", "error_truncated"])
def test_status_diagnostic_schema_requires_keys_and_paired_error_fields(field):
    value = status_diagnostic_value()
    value["grype_status"].pop(field)
    with pytest.raises(ValueError):
        components.validate_failure_diagnostic(value)


@pytest.mark.parametrize("parse", ["empty", "oversize", "invalid_json", "unexpected_shape"])
@pytest.mark.parametrize("field,item", [("valid", False), ("schema_version", "v6.1.11"),
                                        ("built", "2026-10-07T00:00:00Z"), ("error", "invalid"),
                                        ("error_truncated", True)])
def test_status_diagnostic_text_and_valid_only_legal_for_recognized_status(parse, field, item):
    value = status_diagnostic_value()
    value["grype_status"] = {"returncode": 7, "stdout_bytes": 1, "stdout_sha256": "a" * 64,
                             "parse": parse, field: item}
    with pytest.raises(ValueError):
        components.validate_failure_diagnostic(value)


@pytest.mark.parametrize("field,bad", [("stage", "component_query"), ("error_type", "ValueError"),
                                      ("code", "database"), ("prepare_phase", "update"),
                                      ("prepare_phase", None), ("accepted", True), ("accepted", 0)])
def test_status_diagnostic_closed_context_refuses_wrong_stage_type_code_phase_or_acceptance(field, bad):
    value = status_diagnostic_value()
    value[field] = bad
    with pytest.raises(ValueError):
        components.validate_failure_diagnostic(value)


@pytest.mark.parametrize("field", ["stage", "error_type", "code", "prepare_phase", "accepted",
                                  "returncode", "stdout_bytes", "stdout_sha256", "parse", "valid",
                                  "schema_version", "built", "error", "error_truncated", "key", "container"])
def test_status_diagnostic_hostile_values_never_invoke_unknown_protocols(field):
    calls = []

    class Poison(str):
        def __eq__(self, other):
            calls.append("eq")
            raise AssertionError

        def __str__(self):
            calls.append("str")
            raise AssertionError

        def __bool__(self):
            calls.append("bool")
            raise AssertionError

        __hash__ = str.__hash__

    class PoisonDict(dict):
        def __iter__(self):
            calls.append("iter")
            raise AssertionError

        def keys(self):
            calls.append("keys")
            raise AssertionError

    value = status_diagnostic_value()
    if field == "key":
        value["grype_status"][Poison("private-canary")] = "private-canary"
    elif field == "container":
        value["grype_status"] = PoisonDict(value["grype_status"])
    else:
        target = (value if field in {"stage", "error_type", "code", "prepare_phase", "accepted"}
                  else value["grype_status"])
        target[field] = Poison("private-canary")
    with pytest.raises(ValueError):
        components.validate_failure_diagnostic(value)
    assert calls == []


@pytest.mark.parametrize("built", ["2026-10-07T00:00:00Z", "2026-10-07T00:00:00+00:00",
                                  "2026-10-07T00:00:00-00:00"])
def test_status_diagnostic_built_validator_matches_runtime_utc_semantics(built):
    assert errno_runtime.parse_time(built)
    value = status_diagnostic_value()
    value["grype_status"]["built"] = built
    components.validate_failure_diagnostic(value)


@pytest.mark.parametrize("text", ["\U0001f600" * 80, "\U0001f600" * 81, "\ud800" * 81,
                                 '"\\\r\n\x00\x1f' * 20])
def test_status_diagnostic_ascii_one_line_writer_binds_full_unicode_output(tmp_path, capsys, text):
    error = status_diagnostic_error()
    raw = json.dumps({"schemaVersion": "", "valid": False, "error": text}).encode("ascii")
    error.grype_status = errno_runtime.summarize_status(7, raw)
    filesystem_exception_diagnostic_trace().emit(tmp_path, error)
    path, = tmp_path.glob("*.failure.json")
    data = path.read_bytes()
    assert len(data) <= 2048 and data.isascii() and data.count(b"\n") == 1 and data.endswith(b"\n")
    detail = json.loads(data)["grype_status"]
    assert detail["error"] == text[:80] and detail["error_truncated"] is (len(text) > 80)
    assert detail["stdout_bytes"] == len(raw) and detail["stdout_sha256"] == hashlib.sha256(raw).hexdigest()
    assert capsys.readouterr() == ("", "")


def test_status_diagnostic_first_capture_freezes_primitives_before_cleanup_and_later_mutation(tmp_path):
    from contextlib import contextmanager

    error = status_diagnostic_error()
    expected = copy.deepcopy(error.grype_status)
    error.args = ("exception-private-canary",)
    error.filename = "filename-private-canary"
    error.add_note("caller-note-private-canary")

    @contextmanager
    def context():
        try:
            yield None
        finally:
            error.grype_status["error"] = "cleanup-private-canary"
            error.prepare_phase = "update"

    trace = filesystem_exception_diagnostic_trace()
    with pytest.raises(errno_runtime.GrypeRuntimeError) as raised:
        with trace.context(context()):
            raise error
    assert raised.value is error and trace.first["grype_status"] is not error.grype_status
    error.grype_status.clear()
    trace.capture(ValueError("later-private-canary"))
    trace.emit(tmp_path, error)
    path, = tmp_path.glob("*.failure.json")
    assert json.loads(path.read_bytes())["grype_status"] == expected
    assert b"private-canary" not in path.read_bytes()


@pytest.mark.parametrize("defect", ["missing-phase", "wrong-phase", "wrong-stage", "wrong-code", "bad-detail",
                                   "untrusted-error", "attributes-subclass"])
def test_status_diagnostic_capture_omits_ineligible_optional_detail(tmp_path, defect):
    trace = filesystem_exception_diagnostic_trace()
    error = status_diagnostic_error()
    if defect == "missing-phase":
        error.prepare_phase = None
    elif defect == "wrong-phase":
        error.prepare_phase = "update"
    elif defect == "wrong-stage":
        trace.at("component_query")
    elif defect == "wrong-code":
        error.code = "database"
    elif defect == "bad-detail":
        error.grype_status["returncode"] = True
    elif defect == "untrusted-error":
        class Untrusted(errno_runtime.GrypeRuntimeError):
            pass
        error = Untrusted("nonzero")
        error.grype_status = status_diagnostic_value()["grype_status"]
    else:
        class Attributes(dict):
            def get(self, key, *args):
                if key == "__notes__":
                    return []  # Preserve the historical notes boundary.
                pytest.fail("untrusted attribute container inspected")
        error.__dict__ = Attributes(error.__dict__)
    trace.emit(tmp_path, error)
    path, = tmp_path.glob("*.failure.json")
    assert "grype_status" not in json.loads(path.read_bytes())


@pytest.mark.parametrize("size", [2048, 2049])
def test_status_diagnostic_whole_file_budget_includes_newline_omits_only_detail(tmp_path, monkeypatch, size):
    original = json.dumps

    def budget_model(value, *args, **kwargs):
        rendered = original(value, *args, **kwargs)
        if "grype_status" in value:
            rendered += " " * (size - 1 - len(rendered))
        return rendered

    monkeypatch.setattr(components.json, "dumps", budget_model)
    trace = filesystem_exception_diagnostic_trace()
    trace.emit(tmp_path, status_diagnostic_error())
    path, = tmp_path.glob("*.failure.json")
    data = path.read_bytes()
    value = json.loads(data)
    assert ("grype_status" in value) is (size == 2048)
    assert value["code"] == "nonzero" and value["secondary"] == ["owned_cleanup_failed"]
    if size == 2048:
        assert len(data) == 2048
    else:
        previous = status_diagnostic_value()
        previous.pop("grype_status")
        assert data == (original(previous, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def test_status_diagnostic_emission_never_repairs_invalid_original_base(tmp_path):
    trace = filesystem_exception_diagnostic_trace()
    trace.capture(status_diagnostic_error())
    trace.first["accepted"] = True
    with pytest.raises(ValueError):
        trace.emit(tmp_path, status_diagnostic_error())
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("boundary", ["snapshot", "emit"])
def test_status_diagnostic_optional_projection_failure_preserves_caller_primary_and_cleanup(
        tmp_path, monkeypatch, boundary):
    from contextlib import contextmanager

    error = status_diagnostic_error()
    calls = []

    def refuse(*args):
        raise KeyboardInterrupt("optional-private-canary")

    if boundary == "snapshot":
        monkeypatch.setattr(components, "valid_grype_status", refuse)
    else:
        original = components.validate_failure_diagnostic

        def validator(value):
            if "grype_status" in value:
                refuse()
            return original(value)
        monkeypatch.setattr(components, "validate_failure_diagnostic", validator)

    @contextmanager
    def context():
        try:
            yield None
        finally:
            calls.append("cleanup")

    trace = filesystem_exception_diagnostic_trace()
    with pytest.raises(errno_runtime.GrypeRuntimeError) as raised:
        with trace.context(context()):
            raise error
    trace.emit(tmp_path, error)
    path, = tmp_path.glob("*.failure.json")
    assert raised.value is error and calls == ["cleanup"]
    value = json.loads(path.read_bytes())
    assert "grype_status" not in value and value["secondary"] == ["owned_cleanup_failed"]


def test_status_diagnostic_writer_failure_preserves_entrypoint_primary_identity(tmp_path, monkeypatch):
    error = status_diagnostic_error()

    def refuse(args, pins, diagnostic):
        diagnostic.grype_error_type = errno_runtime.GrypeRuntimeError
        diagnostic.at("grype_prepare")
        raise error

    def writing(*args):
        raise OSError("writer-private-canary")

    monkeypatch.setattr(scan, "scan", refuse)
    monkeypatch.setattr(components.FailureDiagnostic, "emit", writing)
    original = scan.script
    monkeypatch.setattr(scan, "script", lambda name: components if name == "component_scanner" else original(name))
    monkeypatch.setattr("sys.argv", ["scan-images.py", "--input", str(tmp_path / "input"), "--image", "redis",
                                    "--platform", "linux/amd64", "--output", str(tmp_path)])
    with pytest.raises(errno_runtime.GrypeRuntimeError) as raised:
        scan.main()
    assert raised.value is error and error.__notes__ == ["owned_cleanup_failed", "scanner_diagnostic_failed"]


# Synthetic Prometheus model: no native capture exists until CI builds the maintained recipe.
def load_models():
    spec = importlib.util.spec_from_file_location("component_scan_models", ROOT / "tests/component_scan_models.py")
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def prometheus_model():
    return load_models().capture("prometheus")


def replace_go_dependency(fixture, path, name, version, *, omit_report=False):
    package = next(p for p in fixture["sbom"]["packages"] if p["name"] == "golang.org/x/net"
                   and p["sourceInfo"].endswith(path))
    package.update({"name": name, "versionInfo": version})
    next(r for r in package["externalRefs"] if r["referenceType"] == "purl")["referenceLocator"] = \
        f"pkg:golang/{name}@{version}"
    result = next(r for r in fixture["trivy"]["Results"] if r["Target"] == path[1:])
    observed = next(p for p in result["Packages"] if p["Name"] == "golang.org/x/net")
    if omit_report:
        result["Packages"].remove(observed)
    else:
        observed.update({"Name": name.lower(), "ID": f"{name.lower()}@{version}", "Version": version})
        observed["Identifier"]["PURL"] = f"pkg:golang/{name.lower()}@{version}"
    return package


@pytest.mark.parametrize("version", ["v0.57.0", "v0.58.0"])
@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("inventory", ["partition", "spdx"])
def test_original_case_distinct_go_paths_refuse_before_missing_report_can_pass(version, reverse, inventory):
    fixture = prometheus_model()
    first = replace_go_dependency(fixture, "/bin/prometheus", "example.com/M", "v0.57.0")
    second = replace_go_dependency(fixture, "/bin/promtool", "example.com/m", version,
                                   omit_report=version == "v0.57.0")
    if reverse:
        fixture["sbom"]["packages"].reverse()
    original = copy.deepcopy(fixture)
    with pytest.raises(ValueError, match="Ambiguous original Go module paths"):
        if inventory == "partition":
            partition = plan(fixture)
            scan.gate(fixture["trivy"], expected=partition["native"], complement=partition)
        else:
            scan.spdx_inventory({"packages": [second, first] if reverse else [first, second]}, service=True)
    assert fixture == original


@pytest.mark.parametrize("repeated", [False, True])
def test_original_azure_spelling_accepts_lowercase_report_and_identical_cross_binary_paths(repeated):
    fixture = prometheus_model() if repeated else capture("node-exporter", "current-amd64")
    paths = ["/bin/prometheus", "/bin/promtool"] if repeated else ["/bin/node_exporter"]
    packages = [replace_go_dependency(fixture, path, "github.com/Azure/azure-sdk-for-go", "v0.57.0")
                for path in paths]
    original = copy.deepcopy(fixture)
    partition = plan(fixture)
    expected = {("golang", "github.com/azure/azure-sdk-for-go", "v0.57.0")}
    assert expected <= partition["native"]
    assert scan.spdx_inventory({"packages": packages}, service=True) == expected
    assert scan.gate(fixture["trivy"], expected=partition["native"], complement=partition) == []
    assert fixture == original


@pytest.mark.parametrize("inventory", ["partition", "spdx"])
@pytest.mark.parametrize("mutation", ["case-mismatch", "missing", "empty", "null", "number"])
def test_original_go_name_is_required_and_must_exactly_match_original_purl(inventory, mutation):
    fixture = prometheus_model()
    first = replace_go_dependency(fixture, "/bin/prometheus", "example.com/m", "v0.57.0")
    second = replace_go_dependency(fixture, "/bin/promtool", "example.com/m", "v0.57.0", omit_report=True)
    if mutation == "missing":
        first.pop("name")
    else:
        first["name"] = {"case-mismatch": "example.com/M", "empty": "", "null": None, "number": 1}[mutation]
    original = copy.deepcopy(fixture)
    with pytest.raises(ValueError, match="Original Go module name differs from its PURL path or is missing"):
        if inventory == "partition":
            partition = plan(fixture)
            scan.gate(fixture["trivy"], expected=partition["native"], complement=partition)
        else:
            scan.spdx_inventory({"packages": [first, second]}, service=True)
    assert fixture == original


def test_original_go_main_module_keeps_case_sensitive_name_and_unversioned_purl():
    fixture = prometheus_model()
    main = next(p for p in fixture["sbom"]["packages"] if p["name"] == "github.com/prometheus/prometheus")
    main["name"] = "github.com/Prometheus/prometheus"
    original = copy.deepcopy(fixture)
    with pytest.raises(ValueError, match="Original Go module name differs from its PURL path or is missing"):
        plan(fixture)
    assert fixture == original


@pytest.mark.parametrize("mutation", ["missing", "changed-version"])
def test_lowercase_go_alias_does_not_excuse_missing_or_changed_package_version(mutation):
    fixture = prometheus_model()
    replace_go_dependency(fixture, "/bin/prometheus", "github.com/Azure/azure-sdk-for-go", "v0.57.0",
                          omit_report=mutation == "missing")
    replace_go_dependency(fixture, "/bin/promtool", "github.com/Azure/azure-sdk-for-go", "v0.57.0",
                          omit_report=mutation == "missing")
    partition = plan(fixture)
    if mutation == "changed-version":
        for result in fixture["trivy"]["Results"]:
            observed = next(p for p in result["Packages"] if p["Name"] == "github.com/azure/azure-sdk-for-go")
            observed["Version"] = "v0.58.0"
            observed["Identifier"]["PURL"] = "pkg:golang/github.com/azure/azure-sdk-for-go@v0.58.0"
    with pytest.raises(ValueError, match="does not cover exact package inventory"):
        scan.gate(fixture["trivy"], expected=partition["native"], complement=partition)


def test_synthetic_prometheus_model_assigns_two_unversioned_binaries_of_one_source_projection(tmp_path):
    fixture = prometheus_model()
    assert fixture["capture"]["service"] == "prometheus" and "synthetic" in fixture["capture"]
    original = copy.deepcopy(fixture)
    partition = plan(fixture)
    assert [claim["binary_path"] for claim in partition["components"]] == ["/bin/busybox", "/bin/prometheus",
                                                                           "/bin/promtool"]
    main_module = ["pkg:golang/github.com/prometheus/prometheus@v0.315.0",
                   "cpe:2.3:a:prometheus:prometheus:3.15.0:*:*:*:*:*:*:*"]
    assert [claim["queries"] for claim in partition["components"]] == [
        ["cpe:2.3:a:busybox:busybox:1.38.0:*:*:*:*:*:*:*"], main_module, main_module]
    for claim in partition["components"][1:]:
        assert claim["original_package"]["versionInfo"] == "UNKNOWN" and claim["binary_version_claim"] is None
        # Go advisory ranges for github.com/prometheus/prometheus are keyed by its module version (v0.315.0 is
        # release 3.15.0); the CPE keeps the release number that NVD CPEs use.
        assert claim["source_release_projection"] == "3.15.0"
        assert claim["source_module_projection"] == "v0.315.0"
    # Shared dependencies are observed once per binary; the native inventory is their union.
    assert partition["software_package_count"] == 91 and len(partition["native"]) == 47
    assert scan.gate(fixture["trivy"], expected=partition["native"], complement=partition,
                     image_id=fixture["capture"]["image_config"], artifact="/input/layout",
                     platform="linux/amd64") == []
    source_inputs(fixture, tmp_path)
    proof = bind(fixture, tmp_path)
    assert proof["binary_paths"] == ["/bin/prometheus", "/bin/promtool"] and "binary_path" not in proof
    assert proof["source_commit"] == "5241a27fe3c6983549fccc32f6e65917408c63cd"
    assert proof["source_archive_sha256"] == "24864cfffc07315d94f9385f35a03046a1c1a345c96e731425a3b5b7ce2ba9b9"
    assert proof["recipe"] == "deploy/service-builds/Dockerfile.prometheus"
    assert proof["recipe_sha256"] == fixture["service_manifest"]["files"][proof["recipe"]]
    documents = {"manifest": fixture["manifest"], "provenance": fixture["provenance"][0]}
    components.bind_components(partition, documents=documents, service="prometheus", platform="linux/amd64",
                               root=tmp_path, service_manifest=fixture["service_manifest"], binder=source.bind,
                               expected_source={"commit": fixture["capture"]["merge"],
                                                "repository": "alebgl77/open-shadow-ai"})
    layer = partition["components"][1]["source_proof"]["binary_copy_layer"]
    for claim in partition["components"][1:]:
        assert claim["source_proof"]["binary_copy_layer"] == layer
        assert claim["original_binary_file"]["comment"] == "layerID: " + layer
        assert claim["source_proof_sha256"] == components.digest(claim["source_proof"])
    assert fixture == original


@pytest.mark.parametrize("mutation", ["missing-promtool", "duplicate-prometheus", "moved-promtool",
                                     "renamed-main", "duplicate-dependency", "promtool-layer"])
def test_synthetic_prometheus_model_refuses_incomplete_or_ambiguous_binaries(mutation, tmp_path):
    fixture = prometheus_model()
    sbom = fixture["sbom"]
    promtool = next(p for p in sbom["packages"] if p.get("sourceInfo", "").endswith("/bin/promtool"))
    prometheus = next(p for p in sbom["packages"] if p.get("sourceInfo", "").endswith("/bin/prometheus")
                      and p["name"] == "github.com/prometheus/prometheus")
    if mutation == "missing-promtool":
        sbom["packages"].remove(promtool)
        sbom["relationships"] = [r for r in sbom["relationships"]
                                 if promtool["SPDXID"] not in (r["spdxElementId"], r["relatedSpdxElement"])]
    elif mutation == "duplicate-prometheus":
        promtool["sourceInfo"] = prometheus["sourceInfo"]
    elif mutation == "moved-promtool":
        promtool["sourceInfo"] = promtool["sourceInfo"].replace("/bin/promtool", "/usr/local/bin/promtool")
    elif mutation == "renamed-main":
        promtool["name"] = "github.com/prometheus/promtool"
        promtool["externalRefs"][1]["referenceLocator"] = "pkg:golang/github.com/prometheus/promtool"
    elif mutation == "duplicate-dependency":
        dependency = next(p for p in sbom["packages"] if p["name"] == "golang.org/x/net"
                          and p["sourceInfo"].endswith("/bin/promtool"))
        clone = copy.deepcopy(dependency)
        clone["SPDXID"] += "-again"
        sbom["packages"].append(clone)
        sbom["relationships"].append({"spdxElementId": components.DOCUMENT_ROOT, "relatedSpdxElement": clone["SPDXID"],
                                      "relationshipType": "CONTAINS"})
    if mutation == "promtool-layer":
        partition = plan(fixture)
        next(f for f in sbom["files"] if f["fileName"] == "bin/promtool")["comment"] = \
            next(f for f in sbom["files"] if f["fileName"] == "bin/busybox")["comment"]
        partition = plan(fixture)
        source_inputs(fixture, tmp_path)
        with pytest.raises(ValueError, match="does not correspond to locked source copy output"):
            components.bind_components(partition, documents={"manifest": fixture["manifest"],
                "provenance": fixture["provenance"][0]}, service="prometheus", platform="linux/amd64",
                root=tmp_path, service_manifest=fixture["service_manifest"], binder=source.bind,
                expected_source={"commit": fixture["capture"]["merge"], "repository": "alebgl77/open-shadow-ai"})
        return
    with pytest.raises(ValueError):
        plan(fixture)


@pytest.mark.parametrize("mutation", ["missing", "swapped-target", "promtool-main-renamed"])
def test_trivy_must_observe_each_prometheus_binary_as_its_own_unversioned_main_module(mutation):
    fixture = prometheus_model()
    partition = plan(fixture)
    results = fixture["trivy"]["Results"]
    if mutation == "missing":
        results.pop()
    elif mutation == "swapped-target":
        results[1]["Target"] = "bin/prometheus"
    else:
        results[1]["Packages"][0]["Name"] = results[1]["Packages"][0]["ID"] = "github.com/prometheus/promtool"
    with pytest.raises(ValueError):
        scan.gate(fixture["trivy"], expected=partition["native"], complement=partition)


def test_prometheus_recipe_graph_copies_both_binaries_in_one_layer_and_smokes_as_nobody():
    recipe = (ROOT / "deploy/service-builds/Dockerfile.prometheus").read_bytes()
    graph = source.expected_graph(recipe, (ROOT / ".dockerignore").read_bytes(), "linux/arm64", "prometheus")
    assert len(graph) == 14 and graph[0]["op"]["Op"]["source"]["identifier"].startswith(
        "docker-image://docker.io/prom/prometheus:v3.15.0@sha256:")
    assert graph[0]["op"]["platform"] == {"Architecture": "arm64", "OS": "linux"}
    actions = graph[8]["op"]["Op"]["file"]["actions"]
    assert [(a["input"], a["output"], a["Action"]["copy"]["src"], a["Action"]["copy"]["dest"]) for a in actions] == [
        (0, -1, "/out/prometheus", "/bin/"), (2, 0, "/out/promtool", "/bin/")]
    assert graph[8]["inputs"] == ["step0:0", "step7:0"]
    licences = graph[9]["op"]["Op"]["file"]["actions"]
    assert [a["Action"]["copy"]["src"] for a in licences] == ["/src/LICENSE", "/src/NOTICE"]
    assert all(a["Action"]["copy"]["dest"] == "/usr/local/share/licenses/shadai/prometheus/" for a in licences)
    final = graph[12]["op"]["Op"]["exec"]["meta"]
    assert final["cwd"] == "/prometheus" and final["user"] == "nobody" and final["env"] == source.BUSYBOX_ENV
    assert final["args"] == ["/bin/sh", "-c", "/bin/prometheus --version && /bin/promtool --version"]
    assert graph[3]["op"]["Op"]["exec"]["meta"]["env"] == source.go_environment(
        next(line.split()[1] for line in recipe.decode().splitlines() if line.startswith("FROM golang:")))
    assert graph[13] == {"id": "step13", "inputs": ["step12:0"], "op": {"Op": {}}}


def test_single_binary_graphs_keep_their_exact_shape_and_hub_identifiers_are_canonical():
    for component, recipe_name, binary, destination in (
            ("node-exporter", "node-exporter", "/out/node_exporter", "/bin/node_exporter"),
            ("gosu", "postgres", "/out/gosu", "/usr/local/bin/gosu")):
        recipe = (ROOT / f"deploy/service-builds/Dockerfile.{recipe_name}").read_bytes()
        graph = source.expected_graph(recipe, (ROOT / ".dockerignore").read_bytes(), "linux/amd64", component)
        actions = graph[8]["op"]["Op"]["file"]["actions"]
        assert len(actions) == 1 and (actions[0]["input"], actions[0]["output"]) == (0, 0)
        assert (actions[0]["Action"]["copy"]["src"], actions[0]["Action"]["copy"]["dest"]) == (binary, destination)
        licence, = graph[9]["op"]["Op"]["file"]["actions"]
        assert licence["Action"]["copy"]["dest"] == f"/usr/local/share/licenses/shadai/{component}/LICENSE"
    for reference, identifier in (("golang:1.26.9-alpine3.24@sha256:" + "a" * 64, "docker.io/library/golang:"),
                                  ("postgres:16.15-alpine3.24@sha256:" + "a" * 64, "docker.io/library/postgres:"),
                                  ("prom/prometheus:v3.15.0@sha256:" + "a" * 64, "docker.io/prom/prometheus:"),
                                  ("quay.io/prometheus/node-exporter:v1.12.1@sha256:" + "a" * 64,
                                   "quay.io/prometheus/node-exporter:"),
                                  ("localhost:5000/library/x:1@sha256:" + "a" * 64, "localhost:5000/library/x:")):
        assert source.source_identifier(reference).startswith("docker-image://" + identifier)
