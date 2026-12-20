"""Synthetic current graph profiles preserve observed evidence and every other binding check."""

import base64
import copy
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name, directory="scripts"):
    spec = importlib.util.spec_from_file_location(name, ROOT / directory / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = load("component_source")
MODELS = load("component_scan_models", "tests")


@pytest.fixture(params=["postgres", "clickhouse"])
def model(tmp_path, request):
    service = request.param
    manifest = json.loads((ROOT / "requirements/service-builds/manifest.json").read_bytes())
    recipe_path = manifest["services"][service]["dockerfile"]
    names = [".dockerignore", "requirements/images.json", recipe_path,
             *(f"{SOURCE.BUSYBOX_DIRECTORY}/{name}" for name in SOURCE.BUSYBOX_FILES)]
    if service == "postgres":
        names += [f"requirements/service-builds/gosu/{name}" for name in ("go.mod", "go.sum", "modules.txt")]
        names += [f"{SOURCE.KRB5_DIRECTORY}/{name}" for name in SOURCE.KRB5_FILES]
    for name in names:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    fixture = MODELS.capture(service)
    source = {"commit": "e" * 40, "repository": "example/shadai"}
    predicate = MODELS.documents(fixture, source)["provenance"]["statement"]["predicate"]
    recipe = (tmp_path / recipe_path).read_bytes()
    metadata = predicate["runDetails"]["metadata"]["buildkit_metadata"]
    metadata["source"]["infos"][0]["data"] = base64.b64encode(recipe).decode()
    dockerignore = (tmp_path / ".dockerignore").read_bytes()
    expected = (SOURCE.expected_clickhouse_graph(recipe, "linux/amd64", dockerignore) if service == "clickhouse"
                else SOURCE.expected_graph(recipe, dockerignore, "linux/amd64", "gosu"))
    graph = copy.deepcopy(expected)
    MODELS.project_current_graph(predicate, graph, service)
    internal = predicate["buildDefinition"]["internalParameters"]
    ci = {key: internal["github_" + key] for key in ("run_id", "run_attempt", "job")}
    if service == "clickhouse":
        predicate["buildDefinition"]["resolvedDependencies"] = MODELS.resolved_dependencies(tmp_path)
    return {"service": service, "root": tmp_path, "manifest": manifest, "recipe_path": recipe_path,
            "predicate": predicate, "graph": graph, "expected": expected,
            "selected": fixture["manifest"], "source": source, "ci": ci}


def context(graph, service):
    return graph[2 if service == "clickhouse" else 4]["op"]["Op"]["source"]


def bind(model):
    arguments = dict(predicate=model["predicate"], platform="linux/amd64", selected_manifest=model["selected"],
                     root=model["root"], service_manifest=model["manifest"], expected_source=model["source"])
    if model["service"] == "clickhouse":
        return SOURCE.bind_clickhouse(**arguments, expected_ci=model["ci"])
    return SOURCE.bind(**arguments, service="postgres")


@pytest.mark.parametrize("missing", [False, True])
def test_current_reviewed_profiles_bind_without_changing_observed_graph_or_hash(model, missing):
    graph = model["graph"]
    if missing:
        del context(graph, model["service"])["attrs"]["local.followpaths"]
    before = copy.deepcopy(model["predicate"])
    expected_before = copy.deepcopy(model["expected"])
    raw = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    assert SOURCE.reviewed_graph_equal(graph, model["expected"], service=model["service"])
    proof = bind(model)
    assert proof["build_graph_sha256"] == SOURCE.sha(raw)
    assert graph is model["predicate"]["buildDefinition"]["internalParameters"]["buildConfig"]["llbDefinition"]
    assert model["predicate"] == before
    assert model["expected"] == expected_before
    assert json.dumps(graph, sort_keys=True, separators=(",", ":")).encode() == raw


@pytest.mark.parametrize("mutation", ["string", "null", "list", "empty-string", "empty-json-list",
                                     "malformed-json", "reordered", "duplicate", "extra-path"])
def test_present_followpaths_must_remain_exactly_canonical(model, mutation):
    attrs = context(model["graph"], model["service"])["attrs"]
    paths = json.loads(attrs["local.followpaths"])
    values = {"string": "wrong", "null": None, "list": paths, "empty-string": "", "empty-json-list": "[]",
              "malformed-json": "[", "reordered": json.dumps(paths[::-1], separators=(",", ":")),
              "duplicate": json.dumps([*paths, paths[0]], separators=(",", ":")),
              "extra-path": json.dumps([*paths, ".env"], separators=(",", ":"))}
    attrs["local.followpaths"] = values[mutation]
    with pytest.raises(ValueError, match="dataflow"):
        bind(model)


@pytest.mark.parametrize("mutation", ["missing-excludes", "changed-excludes", "missing-shared-key",
                                     "changed-shared-key", "extra-attr", "extra-source-field"])
def test_missing_followpaths_does_not_make_other_context_fields_optional(model, mutation):
    source = context(model["graph"], model["service"])
    attrs = source["attrs"]
    del attrs["local.followpaths"]
    if mutation == "missing-excludes":
        del attrs["local.excludepatterns"]
    elif mutation == "changed-excludes":
        attrs["local.excludepatterns"] = "[]"
    elif mutation == "missing-shared-key":
        del attrs["local.sharedkeyhint"]
    elif mutation == "changed-shared-key":
        attrs["local.sharedkeyhint"] = "other"
    elif mutation == "extra-attr":
        attrs["local.extra"] = "unreviewed"
    else:
        source["extra"] = "unreviewed"
    with pytest.raises(ValueError, match="dataflow"):
        bind(model)


@pytest.mark.parametrize("mutation", ["id", "identifier", "missing-excludes", "missing-shared-key", "extra-attr",
                                     "malformed-node", "historical-size", "other-node", "other-role"])
def test_alternative_profile_is_confined_to_the_reviewed_expected_node_and_role(model, mutation):
    expected = copy.deepcopy(model["expected"])
    index = 2 if model["service"] == "clickhouse" else 4
    source = context(expected, model["service"])
    service = model["service"]
    if mutation == "id":
        expected[index]["id"] = "other"
    elif mutation == "identifier":
        source["identifier"] = "local://other"
    elif mutation == "missing-excludes":
        del source["attrs"]["local.excludepatterns"]
    elif mutation == "missing-shared-key":
        del source["attrs"]["local.sharedkeyhint"]
    elif mutation == "extra-attr":
        source["attrs"]["local.extra"] = "unreviewed"
    elif mutation == "malformed-node":
        expected[index]["op"] = None
    elif mutation == "historical-size":
        # Synthetic shortened profiles test the explicit old 14/5-node size boundary.
        expected = expected[:5 if service == "clickhouse" else 14]
    elif mutation == "other-node":
        expected[0]["op"]["Op"]["source"]["attrs"] = copy.deepcopy(source["attrs"])
    else:
        service = "node-exporter"
    actual = copy.deepcopy(expected)
    if mutation == "malformed-node":
        actual[index]["op"] = {"Op": {"source": {"identifier": "local://context", "attrs": {}}}}
    else:
        changed = actual[0]["op"]["Op"]["source"] if mutation == "other-node" else context(actual, model["service"])
        del changed["attrs"]["local.followpaths"]
    before = copy.deepcopy(actual)
    assert not SOURCE.reviewed_graph_equal(actual, expected, service=service)
    assert actual == before


@pytest.mark.parametrize("mutation", ["extra-node", "disconnected-edge", "copy-selector", "helper-literal",
    "helper-bytes", "source-commit", "readonly", "tmpfs", "network", "resolve-mode", "resource-usage",
    "input-bool", "input-float", "output-float", "readonly-int", "readonly-float", "network-float"])
def test_missing_followpaths_preserves_all_other_graph_and_source_rejections(model, mutation):
    graph = model["graph"]
    del context(graph, model["service"])["attrs"]["local.followpaths"]
    clickhouse = model["service"] == "clickhouse"
    final = graph[-2]["op"]["Op"]["exec"]
    compile_exec = graph[5 if clickhouse else 14]["op"]["Op"]["exec"]
    if mutation == "extra-node":
        graph.append(copy.deepcopy(graph[-1]))
    elif mutation == "disconnected-edge":
        graph[-2]["inputs"][1] = "step1:0"
    elif mutation == "copy-selector":
        graph[3 if clickhouse else 12]["op"]["Op"]["file"]["actions"][0]["Action"]["copy"]["src"] = "/.env"
    elif mutation == "helper-literal":
        args = graph[4 if clickhouse else 13]["op"]["Op"]["exec"]["meta"]["args"]
        digest = model["manifest"]["files"][f"{SOURCE.BUSYBOX_DIRECTORY}/install.sh"]
        assert digest in args[-1]
        args[-1] = args[-1].replace(digest, "0" * 64)
    elif mutation == "helper-bytes":
        path = model["root"] / SOURCE.BUSYBOX_DIRECTORY / "install.sh"
        path.write_bytes(path.read_bytes() + b"\n# substituted\n")
    elif mutation == "source-commit":
        model["predicate"]["runDetails"]["metadata"]["buildkit_metadata"]["vcs"]["revision"] = "0" * 40
    elif mutation == "readonly":
        final["mounts"][1]["readonly"] = False
    elif mutation == "tmpfs":
        compile_exec["mounts"].pop()
    elif mutation == "network":
        compile_exec["network"] = 0
    elif mutation == "resolve-mode":
        graph[0]["op"]["Op"]["source"]["attrs"] = {"image.resolvemode": "pull"}
    elif mutation == "resource-usage":
        compile_exec["resourceUsage"] = {}
    elif mutation in {"input-bool", "input-float"}:
        final["mounts"][1]["input"] = True if mutation == "input-bool" else 1.0
    elif mutation == "output-float":
        final["mounts"][1]["output"] = -1.0
    elif mutation in {"readonly-int", "readonly-float"}:
        final["mounts"][1]["readonly"] = 1 if mutation == "readonly-int" else 1.0
    else:
        compile_exec["network"] = 2.0
    before = copy.deepcopy(model["predicate"])
    with pytest.raises(ValueError):
        bind(model)
    assert model["predicate"] == before
