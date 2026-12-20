"""Synthetic current graph contracts; these models do not qualify a native ARM image."""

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
    graph = (SOURCE.expected_clickhouse_graph(recipe, "linux/amd64", (tmp_path / ".dockerignore").read_bytes())
             if service == "clickhouse" else SOURCE.expected_graph(
                 recipe, (tmp_path / ".dockerignore").read_bytes(), "linux/amd64", "gosu"))
    MODELS.project_current_graph(predicate, graph, service)
    internal = predicate["buildDefinition"]["internalParameters"]
    ci = {key: internal["github_" + key] for key in ("run_id", "run_attempt", "job")}
    if service == "clickhouse":
        predicate["buildDefinition"]["resolvedDependencies"] = MODELS.resolved_dependencies(tmp_path)
    return {"service": service, "root": tmp_path, "manifest": manifest, "recipe": recipe,
            "recipe_path": recipe_path, "predicate": predicate, "graph": graph,
            "selected": fixture["manifest"], "source": source, "ci": ci}


def bind(model):
    arguments = dict(predicate=model["predicate"], platform="linux/amd64", selected_manifest=model["selected"],
                     root=model["root"], service_manifest=model["manifest"], expected_source=model["source"])
    if model["service"] == "clickhouse":
        return SOURCE.bind_clickhouse(**arguments, expected_ci=model["ci"])
    return SOURCE.bind(**arguments, service="postgres")


def test_current_prepared_branch_is_connected_and_all_consumed_hashes_are_bound(model):
    proof = bind(model)
    graph = model["graph"]
    assert len(graph) == (9 if model["service"] == "clickhouse" else 20)
    context = graph[2 if model["service"] == "clickhouse" else 4]["op"]["Op"]["source"]["attrs"]
    followed = json.loads(context["local.followpaths"])
    assert all(f"{SOURCE.BUSYBOX_DIRECTORY}/{name}" in followed for name in SOURCE.BUSYBOX_FILES)
    hashes = proof["maintenance_input_hashes"]
    expected_hashes = {f"{SOURCE.BUSYBOX_DIRECTORY}/{name}" for name in SOURCE.BUSYBOX_FILES}
    if model["service"] == "postgres":
        expected_hashes |= {f"{SOURCE.KRB5_DIRECTORY}/{name}" for name in SOURCE.KRB5_FILES}
    assert set(hashes) == expected_hashes
    for name, digest in hashes.items():
        stage = "krb5" if "/krb5/" in name else "busybox"
        assert f"'{digest}  /{stage}-helper/{Path(name).name}'".encode() in model["recipe"]
    prepared = graph[5 if model["service"] == "clickhouse" else 14]
    final = graph[-2]
    assert prepared["id"] + ":0" in final["inputs"]
    assert final["op"]["Op"]["exec"]["mounts"][1:3] == [
        {"dest": "/busybox", "input": 1, "output": -1, "readonly": True, "selector": "/out"},
        {"dest": "/busybox-helper", "input": 1, "output": -1, "readonly": True,
         "selector": "/busybox-helper"}]
    assert proof["rootfs_output"] == final["id"] + ":0"
    assert proof["terminal"] == graph[-1]["id"]


def test_graph_output_does_not_expose_shared_runtime_environment(model):
    original = list(SOURCE.PG_ENV)
    model["graph"][-2]["op"]["Op"]["exec"]["meta"]["env"].append("SUBSTITUTED=value")
    assert SOURCE.PG_ENV == original


@pytest.mark.parametrize("mutation", ["online-compile", "missing-tmpfs", "wrong-tmpfs-type", "wrong-tmpfs-path",
    "writable-apks", "writable-helper", "fresh-context-helper", "disconnected-prepared", "helper-literal",
    "helper-followpath", "wrong-copied-helper", "extra-node", "duplicate-material", "ambiguous-terminal"])
def test_prepared_branch_and_handoff_mutations_are_refused(model, mutation):
    graph = model["graph"]
    clickhouse = model["service"] == "clickhouse"
    compile_exec = graph[5 if clickhouse else 14]["op"]["Op"]["exec"]
    final = graph[-2]
    if mutation == "online-compile":
        del compile_exec["network"]
    elif mutation == "missing-tmpfs":
        compile_exec["mounts"].pop()
    elif mutation == "wrong-tmpfs-type":
        compile_exec["mounts"][1]["mountType"] = 0
    elif mutation == "wrong-tmpfs-path":
        compile_exec["mounts"][1]["dest"] = "/root"
    elif mutation in {"writable-apks", "writable-helper"}:
        final["op"]["Op"]["exec"]["mounts"][1 if mutation == "writable-apks" else 2]["readonly"] = False
    elif mutation == "fresh-context-helper":
        final["inputs"][1] = "step2:0" if clickhouse else "step4:0"
    elif mutation == "disconnected-prepared":
        final["inputs"][1] = "step1:0"
    elif mutation == "helper-literal":
        fetch = graph[4 if clickhouse else 13]["op"]["Op"]["exec"]["meta"]["args"]
        fetch[-1] = fetch[-1].replace("/busybox-helper/install.sh", "/busybox-helper/unbound.sh")
    elif mutation == "helper-followpath":
        graph[2 if clickhouse else 4]["op"]["Op"]["source"]["attrs"]["local.followpaths"] = '[".env"]'
    elif mutation == "wrong-copied-helper":
        graph[3 if clickhouse else 12]["op"]["Op"]["file"]["actions"][0]["Action"]["copy"]["src"] = "/.env"
    elif mutation == "extra-node":
        graph.append(copy.deepcopy(graph[-1]))
    elif mutation == "duplicate-material":
        if clickhouse:
            dependencies = model["predicate"]["buildDefinition"]["resolvedDependencies"]
            dependencies.append(copy.deepcopy(dependencies[0]))
        else:
            mapping = model["predicate"]["buildDefinition"]["internalParameters"]["buildConfig"]["digestMapping"]
            mapping["sha256:" + "a" * 64] = "step1"
    else:
        stacks = model["predicate"]["runDetails"]["metadata"]["buildkit_metadata"]["layers"]
        key = final["id"] + ":0"
        stacks[key].append(copy.deepcopy(stacks[key][0]))
    with pytest.raises(ValueError):
        bind(model)


@pytest.mark.parametrize("mutation", ["missing", "changed", "missing-literal"])
def test_consumed_helper_bytes_cannot_be_substituted_or_omitted(model, mutation):
    name = f"{SOURCE.BUSYBOX_DIRECTORY}/install.sh"
    path = model["root"] / name
    if mutation == "missing":
        path.unlink()
    elif mutation == "changed":
        path.write_bytes(path.read_bytes() + b"\n# substituted\n")
    else:
        digest = model["manifest"]["files"][name]
        recipe = model["recipe"].replace(digest.encode(), b"0" * 64)
        (model["root"] / model["recipe_path"]).write_bytes(recipe)
        model["manifest"]["files"][model["recipe_path"]] = SOURCE.sha(recipe)
        metadata = model["predicate"]["runDetails"]["metadata"]["buildkit_metadata"]
        metadata["source"]["infos"][0]["data"] = base64.b64encode(recipe).decode()
        graph = (SOURCE.expected_clickhouse_graph(recipe, "linux/amd64",
                 (model["root"] / ".dockerignore").read_bytes()) if model["service"] == "clickhouse" else
                 SOURCE.expected_graph(recipe, (model["root"] / ".dockerignore").read_bytes(),
                                       "linux/amd64", "gosu"))
        MODELS.project_current_graph(model["predicate"], graph, model["service"])
    with pytest.raises(ValueError, match="consumed-input hash mismatch"):
        bind(model)
