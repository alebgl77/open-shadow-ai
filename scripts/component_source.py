"""Bind reviewed BuildKit recipes to a selected OCI root filesystem.

BuildKit provenance is observed evidence until separately authenticated by CI.
This verifier does not infer an observed binary version or unpack image layers.
"""

import base64
import copy
import hashlib
import json
import re
from pathlib import Path

GO_PATH = "PATH=/go/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
GO_ENV = ["GOPATH=/go", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off",
          "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org", "GOFLAGS=-mod=readonly", "GOTELEMETRY=off"]
COMPILER = re.compile(r"golang:(\d+\.\d+\.\d+)-alpine3\.24@sha256:[a-f0-9]{64}")
PG_ENV = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "GOSU_VERSION=1.20",
          "LANG=en_US.utf8", "PG_MAJOR=16", "PG_VERSION=16.16",
          "PG_SHA256=9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a",
          "DOCKER_PG_LLVM_DEPS=llvm22-dev \t\tclang22", "PGDATA=/var/lib/postgresql/data"]
GZIP_TYPES = {"application/vnd.docker.image.rootfs.diff.tar.gzip", "application/vnd.oci.image.layer.v1.tar+gzip"}
LAYER_TYPES = GZIP_TYPES | {"application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+zstd"}
BUSYBOX_ENV = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
BUSYBOX_FILES = (".gitattributes", "README.md", "archive-paths.txt", "build.sh", "inputs.lock", "install.sh",
                 "package-paths.txt", "sources.sha256")
BUSYBOX_DIRECTORY = "requirements/service-builds/busybox"
KRB5_DIRECTORY = "requirements/service-builds/krb5"
KRB5_FILES = BUSYBOX_FILES
BUSYBOX_BUILD_FLAGS = "--network=none --mount=type=tmpfs,target=/root/.abuild"
BUSYBOX_MOUNTS = ("--mount=type=bind,from=busybox,source=/out,target=/busybox,ro",
                  "--mount=type=bind,from=busybox,source=/busybox-helper,target=/busybox-helper,ro")
KRB5_MOUNTS = ("--mount=type=bind,from=krb5,source=/out,target=/krb5,ro",
               "--mount=type=bind,from=krb5,source=/krb5-helper,target=/krb5-helper,ro")
# Component, exact release commit, SHA256 of the pinned source archive (GitHub release archive for
# gosu/node_exporter, publisher Go module zip for Prometheus) and the runtime binaries it produces.
SOURCES = {
    "postgres": ("gosu", "6456aaa0f3c854d199d0f037f068eb97515b7513",
                 "33d7537d588ea49458b9509bcf4554bdf5ceacc66da71e5caa1058ea3b689c3b", ("/usr/local/bin/gosu",)),
    "node-exporter": ("node-exporter", "6044da783597cc3b57aef7580ddcdcff58a4ee99",
                      "cfec7478aa9bfd011f29df084584b7c7b68dfef85a24d28e9d6d5f88224f83c3", ("/bin/node_exporter",)),
    "prometheus": ("prometheus", "5241a27fe3c6983549fccc32f6e65917408c63cd",
                   "24864cfffc07315d94f9385f35a03046a1c1a345c96e731425a3b5b7ce2ba9b9",
                   ("/bin/prometheus", "/bin/promtool")),
}
# Per component: build-stage outputs copied into the runtime (source, destination), the publisher
# licence files copied beside them, and the pinned service base's final-stage environment,
# working directory and user as recorded in its official image configuration.
RECIPES = {
    "gosu": ((("/out/gosu", "/usr/local/bin/gosu"),), ("LICENSE",), (PG_ENV, "/", None)),
    "node-exporter": ((("/out/node_exporter", "/bin/node_exporter"),), ("LICENSE",), (BUSYBOX_ENV, "/", "nobody")),
    "prometheus": ((("/out/prometheus", "/bin/"), ("/out/promtool", "/bin/")), ("LICENSE", "NOTICE"),
                   (BUSYBOX_ENV, "/prometheus", "nobody")),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def go_environment(compiler):
    """The official golang image environment of the recipe's exact pinned compiler plus the recipe's own ENV."""
    match = COMPILER.fullmatch(compiler)
    if not match:
        raise ValueError("Unsupported maintained compiler image")
    return [GO_PATH, "GOLANG_VERSION=" + match[1], *GO_ENV]


def source_identifier(reference):
    """BuildKit's canonical identifier: Docker Hub references gain docker.io/ and library/ as needed."""
    registry = reference.split("/", 1)[0]
    if "/" not in reference:
        reference = "docker.io/library/" + reference
    elif "." not in registry and ":" not in registry:
        reference = "docker.io/" + reference
    return "docker-image://" + reference


def maintenance_inputs(root, manifest, recipe):
    """The typed graph consumes these exact checked bytes before either helper is executed."""
    result = {}
    helpers = [(BUSYBOX_DIRECTORY, BUSYBOX_FILES, "busybox")]
    if b" AS krb5\n" in recipe:
        helpers.append((KRB5_DIRECTORY, KRB5_FILES, "krb5"))
    for directory, files, stage in helpers:
        for filename in files:
            name = f"{directory}/{filename}"
            path = root / name
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
                raise ValueError("Source projection maintenance consumed-input hash mismatch")
            digest = sha(path.read_bytes())
            if digest != manifest["files"].get(name) or \
                    f"'{digest}  /{stage}-helper/{filename}'".encode() not in recipe:
                raise ValueError("Source projection maintenance consumed-input hash mismatch")
            result[name] = digest
    return result


def base_go_environment(compiler):
    return go_environment(compiler)[:2] + ["GOTOOLCHAIN=local", "GOPATH=/go"]


def context_source(dockerignore, paths):
    excluded = [line.strip().strip("/") for line in dockerignore.decode("utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")]
    return {"source": {"identifier": "local://context", "attrs": {
        "local.excludepatterns": json.dumps(excluded, separators=(",", ":")),
        "local.followpaths": json.dumps(sorted(paths), separators=(",", ":")),
        "local.sharedkeyhint": "context"}}}


def expected_graph(recipe, dockerignore, platform, component):
    """Exact ports, actions, commands, environment and mounts for the closed recipes."""
    instructions = recipe.decode("utf-8").replace("\\\n", "").splitlines()
    runs = [line[4:] for line in instructions if line.startswith("RUN ")]
    bases = [line.split()[1] for line in instructions if line.startswith("FROM ")]
    rebuilt = " AS busybox\n" in recipe.decode("utf-8")
    if rebuilt and (component != "gosu" or len(runs) != 7 or len(bases) != 4 or bases[:3] != [bases[0]] * 3
                    or " AS krb5\n" not in recipe.decode("utf-8")) or \
            not rebuilt and (len(runs) != 3 or len(bases) != 2):
        raise ValueError("Unsupported maintained recipe template")
    native_platform = {"Architecture": platform.split("/")[1], "OS": "linux"}
    go_env = go_environment(bases[0])
    graph = []

    def add(body, inputs=None, *, native=False, terminal=False):
        op = {"Op": body}
        if not terminal:
            op["constraints"] = {}
        if native:
            op["platform"] = native_platform
        node = {"id": f"step{len(graph)}", "op": op}
        if inputs:
            node["inputs"] = inputs
        graph.append(node)

    def copy(source, destination, input_port=0, output_port=0):
        return {"input": input_port, "secondaryInput": 1, "output": output_port,
                "Action": {"copy": {"src": source, "dest": destination, "mode": -1,
                           "followSymlink": True, "dirCopyContents": True, "allowWildcard": True,
                           "allowEmptyWildcard": True, "createDestPath": True, "timestamp": -1}}}

    def run(command, environment, cwd="/src", user=None):
        meta = {"args": ["/bin/sh", "-c", command], "env": list(environment), "cwd": cwd,
                "removeMountStubsRecursive": True}
        if user:
            meta["user"] = user
        return {"exec": {"meta": meta, "mounts": [{"dest": "/"}]}}

    add({"source": {"identifier": source_identifier(bases[-1])}}, native=True)
    add({"source": {"identifier": source_identifier(bases[0])}}, native=True)
    add({"file": {"actions": [{"input": 0, "secondaryInput": -1, "output": 0,
         "Action": {"mkdir": {"path": "/src", "mode": 493, "makeParents": True, "timestamp": -1}}}]}}, ["step1:0"])
    add(run(runs[0], go_env), ["step2:0"], native=True)
    directory = f"requirements/service-builds/{component}"
    paths = [f"{directory}/{file}" for file in ("go.mod", "go.sum", "modules.txt")]
    if rebuilt:
        paths += [f"{BUSYBOX_DIRECTORY}/{file}" for file in BUSYBOX_FILES]
        paths += [f"{KRB5_DIRECTORY}/{file}" for file in KRB5_FILES]
    add(context_source(dockerignore, paths))
    add({"file": {"actions": [copy(f"/{directory}/go.mod", "/src/", output_port=-1),
         copy(f"/{directory}/go.sum", "/src/", input_port=2)]}}, ["step3:0", "step4:0"])
    add({"file": {"actions": [copy(f"/{directory}/modules.txt", "/locked-modules.txt")]}}, ["step5:0", "step4:0"])
    add(run(runs[1], go_env), ["step6:0"], native=True)

    def copies(pairs):
        """One COPY instruction: a single file keeps its path, several files land in one directory."""
        if len(pairs) == 1:
            return [copy(*pairs[0])]
        return [copy(source, destination, input_port=0 if index == 0 else index + 1,
                     output_port=-1 if index < len(pairs) - 1 else 0)
                for index, (source, destination) in enumerate(pairs)]

    binaries, licence_files, (final_env, final_cwd, final_user) = RECIPES[component]
    add({"file": {"actions": copies(binaries)}}, ["step0:0", "step7:0"])
    licenses = f"/usr/local/share/licenses/shadai/{component}/"
    add({"file": {"actions": copies([(f"/src/{name}", licenses + name if len(licence_files) == 1 else licenses)
                                     for name in licence_files])}}, ["step8:0", "step7:0"])
    add({"file": {"actions": [copy("/usr/local/go/LICENSE", licenses + "GO-LICENSE")]}}, ["step9:0", "step7:0"])
    add({"file": {"actions": [copy("/out/GO-MODULES.txt", licenses, output_port=-1),
         copy("/out/THIRD-PARTY-NOTICES.txt", licenses, input_port=2)]}}, ["step10:0", "step7:0"])
    if rebuilt:
        pairs = [(f"/{BUSYBOX_DIRECTORY}/{file}", "/busybox-helper/") for file in BUSYBOX_FILES]
        add({"file": {"actions": copies(pairs)}}, ["step1:0", "step4:0"])
        add(run(runs[2], base_go_environment(bases[0]), cwd="/go"), ["step12:0"], native=True)
        if not runs[3].startswith(BUSYBOX_BUILD_FLAGS + " "):
            raise ValueError("Unsupported BusyBox offline key mount")
        compile_run = run(runs[3][len(BUSYBOX_BUILD_FLAGS):].lstrip(), base_go_environment(bases[0]), cwd="/go")
        compile_run["exec"]["network"] = 2
        compile_run["exec"]["mounts"].append({"input": -1, "dest": "/root/.abuild", "output": -1,
                                              "mountType": 4, "TmpfsOpt": {}})
        add(compile_run, ["step13:0"], native=True)
        pairs = [(f"/{KRB5_DIRECTORY}/{file}", "/krb5-helper/") for file in KRB5_FILES]
        add({"file": {"actions": copies(pairs)}}, ["step1:0", "step4:0"])
        add(run(runs[4], base_go_environment(bases[0]), cwd="/go"), ["step15:0"], native=True)
        if not runs[5].startswith(BUSYBOX_BUILD_FLAGS + " "):
            raise ValueError("Unsupported krb5 offline key mount")
        krb5_run = run(runs[5][len(BUSYBOX_BUILD_FLAGS):].lstrip(), base_go_environment(bases[0]), cwd="/go")
        krb5_run["exec"]["network"] = 2
        krb5_run["exec"]["mounts"].append({"input": -1, "dest": "/root/.abuild", "output": -1,
                                          "mountType": 4, "TmpfsOpt": {}})
        add(krb5_run, ["step16:0"], native=True)
    final_command = runs[-1]
    final_inputs = ["step11:0"]
    final_run = run(final_command, final_env, cwd=final_cwd, user=final_user)
    if component == "gosu" and final_command.startswith("--mount="):
        mount, command = final_command.split(None, 1)
        if mount != "--mount=type=bind,from=build,source=/packages,target=/packages,ro":
            raise ValueError("Unsupported maintained PostgreSQL package mount")
        if rebuilt:
            for expected_mount in (*BUSYBOX_MOUNTS, *KRB5_MOUNTS):
                actual_mount, command = command.lstrip().split(None, 1)
                if actual_mount != expected_mount:
                    raise ValueError("Unsupported maintained native-helper read-only handoff")
        final_run["exec"]["meta"]["args"][-1] = command
        if rebuilt:
            final_run["exec"]["mounts"] += [
                {"dest": "/busybox", "input": 1, "output": -1, "readonly": True, "selector": "/out"},
                {"dest": "/busybox-helper", "input": 1, "output": -1, "readonly": True,
                 "selector": "/busybox-helper"}]
            final_inputs.append("step14:0")
            final_run["exec"]["mounts"] += [
                {"dest": "/krb5", "input": 2, "output": -1, "readonly": True, "selector": "/out"},
                {"dest": "/krb5-helper", "input": 2, "output": -1, "readonly": True,
                 "selector": "/krb5-helper"}]
            final_inputs.append("step17:0")
        final_run["exec"]["mounts"].append(
            {"dest": "/packages", "input": 3 if rebuilt else 1, "output": -1,
             "readonly": True, "selector": "/packages"})
        final_inputs.append("step7:0")
    add(final_run, final_inputs, native=True)
    add({}, ["step18:0" if rebuilt else "step12:0"], terminal=True)
    return graph


def typed_equal(actual, expected):
    """JSON flags, ports and descriptor numbers cannot alias bool/int/float."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(type(key) is str and
            typed_equal(actual[key], value) for key, value in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(typed_equal(left, right)
            for left, right in zip(actual, expected, strict=True))
    return actual == expected


def reviewed_graph_equal(actual, expected, *, service):
    """Accept only the two reviewed context sync profiles without rewriting observed evidence."""
    if typed_equal(actual, expected):
        return True
    profile = {"postgres": (20, 4), "clickhouse": (9, 2)}.get(service)
    if profile is None or type(expected) is not list or len(expected) != profile[0]:
        return False
    index = profile[1]
    try:
        node = expected[index]
        source = node["op"]["Op"]["source"]
        attrs = source["attrs"]
        if node["id"] != f"step{index}" or source["identifier"] != "local://context" or \
                type(attrs) is not dict or set(attrs) != {
                    "local.excludepatterns", "local.sharedkeyhint", "local.followpaths"}:
            return False
    except (KeyError, TypeError):
        return False
    alternative = copy.deepcopy(expected)
    del alternative[index]["op"]["Op"]["source"]["attrs"]["local.followpaths"]
    return typed_equal(actual, alternative)


def bind(predicate, *, service, platform, selected_manifest, root, service_manifest, expected_source):
    """Refuse missing, disconnected, ambiguous or stale BuildKit source evidence."""
    component, commit, archive_hash, paths = SOURCES[service]
    component_record = service_manifest["components"][component]
    if component_record["commit"] != commit or component_record["source_sha256"] != archive_hash:
        raise ValueError("Source projection release mismatch")
    recipe_path = service_manifest["services"][service]["dockerfile"]
    recipe = (root / recipe_path).read_bytes()
    recipe_hash = sha(recipe)
    if recipe_hash != service_manifest["files"][recipe_path]:
        raise ValueError("Source projection recipe hash mismatch")
    lock_hashes = {}
    for filename in ("go.mod", "go.sum", "modules.txt"):
        name = f"requirements/service-builds/{component}/{filename}"
        lock_hashes[name] = sha((root / name).read_bytes())
        if lock_hashes[name] != service_manifest["files"][name] or lock_hashes[name].encode() not in recipe:
            raise ValueError("Source projection module hash mismatch")
    definition = predicate.get("buildDefinition", {})
    if definition.get("buildType") != "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md":
        raise ValueError("Unsupported source projection provenance")
    config = definition.get("internalParameters", {}).get("buildConfig", {})
    metadata = predicate.get("runDetails", {}).get("metadata", {}).get("buildkit_metadata", {})
    infos = metadata.get("source", {}).get("infos")
    if not isinstance(infos, list) or len(infos) != 1 or infos[0].get("filename") != Path(recipe_path).name or \
            infos[0].get("language") != "Dockerfile":
        raise ValueError("Missing or ambiguous embedded source recipe")
    try:
        embedded = base64.b64decode(infos[0]["data"], validate=True)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Invalid embedded source recipe") from error
    if embedded != recipe:
        raise ValueError("Embedded source recipe is stale or different")
    external = definition.get("externalParameters", {})
    if external.get("configSource") != {"path": Path(recipe_path).name} or \
            external.get("request", {}).get("root", {}).get("configSource") != {"path": Path(recipe_path).name}:
        raise ValueError("Source projection recipe location mismatch")
    observed_source = external.get("request", {}).get("root", {}).get("request", {}).get("args", {})
    source_url = "https://github.com/" + expected_source["repository"]
    if observed_source.get("vcs:revision") != expected_source["commit"] or \
            observed_source.get("vcs:source") != source_url or \
            metadata.get("vcs", {}).get("revision") != expected_source["commit"] or \
            metadata.get("vcs", {}).get("source") != source_url:
        raise ValueError("Observed BuildKit source hints differ from invocation")
    expected_external = {"configSource": {"path": Path(recipe_path).name}, "request": {
        "frontend": "dockerfile.v0", "locals": [{"name": "context"}, {"name": "dockerfile"}],
        "root": {"configSource": {"path": Path(recipe_path).name}, "request": {"args": {
            "vcs:localdir:context": ".", "vcs:localdir:dockerfile": "deploy/service-builds",
            "vcs:revision": expected_source["commit"], "vcs:source": source_url}}}, "compatibilityVersion": 30}}
    if not typed_equal(external, expected_external):
        raise ValueError("Source projection build invocation differs from reviewed template")
    graph = config.get("llbDefinition")
    expected = expected_graph(recipe, (root / ".dockerignore").read_bytes(), platform, component)
    rebuilt = component == "gosu" and len(expected) == 20
    maintenance_hashes = maintenance_inputs(root, service_manifest, recipe) if rebuilt else {}
    if not reviewed_graph_equal(graph, expected, service=service):
        raise ValueError("Source projection BuildKit dataflow differs from reviewed recipe")
    mapping = config.get("digestMapping")
    if not isinstance(mapping, dict) or len(mapping) != len(expected) or \
            set(mapping.values()) != {n["id"] for n in expected} or \
            any(not isinstance(k, str) or len(k) != 71 or not k.startswith("sha256:") or
                any(c not in "0123456789abcdef" for c in k[7:]) for k in mapping):
        raise ValueError("Ambiguous source projection node identities")
    rootfs_output = expected[-2]["id"] + ":0"
    alternatives = metadata.get("layers", {}).get(rootfs_output)
    if not isinstance(alternatives, list) or len(alternatives) != 1 or not isinstance(alternatives[0], list):
        raise ValueError("Ambiguous terminal source projection layer stack")
    layers = selected_manifest.get("layers")
    if not isinstance(layers, list) or not layers or len(layers) != len(alternatives[0]):
        raise ValueError("Source projection does not reach selected root filesystem")
    def same_descriptor(observed, exported):
        left, right = observed.get("mediaType"), exported.get("mediaType")
        return typed_equal(observed.get("digest"), exported.get("digest")) and \
            type(exported.get("size")) is int and typed_equal(observed.get("size"), exported.get("size")) and \
            left in LAYER_TYPES and right in LAYER_TYPES and (left == right or {left, right} == GZIP_TYPES)

    if any(not same_descriptor(observed, exported) for observed, exported in zip(alternatives[0], layers, strict=True)):
        raise ValueError("Source projection terminal layer descriptor mismatch")
    previous_size = None
    binary_copy_layer = None
    for step in ([8, 9, 10, 11, 18] if rebuilt else range(8, 13)):
        candidates = metadata.get("layers", {}).get(f"step{step}:0")
        if not isinstance(candidates, list) or len(candidates) != 1 or not isinstance(candidates[0], list) or \
                not candidates[0] or len(candidates[0]) > len(layers) or \
                previous_size is not None and len(candidates[0]) != previous_size + 1 or \
                any(not same_descriptor(left, right) for left, right in zip(candidates[0], layers)):
            raise ValueError("Source projection copy/licence/smoke layer chain is discontinuous")
        previous_size = len(candidates[0])
        if step == 8:
            binary_copy_layer = candidates[0][-1]["digest"]
    # A recipe producing one binary keeps its single path; several binaries copied by one COPY share
    # the same output layer and are listed together.
    binary = {"binary_path": paths[0]} if len(paths) == 1 else {"binary_paths": list(paths)}
    return {"claim_kind": "observed_build_source_projection", "authenticated_provenance": False,
            "source_component": component, "source_commit": commit, "source_archive_sha256": archive_hash,
            "recipe": recipe_path, "recipe_sha256": recipe_hash, "module_hashes": lock_hashes,
            **binary, "binary_version_claim": None,
            "binary_copy_layer": binary_copy_layer, "dockerignore_sha256": sha((root / ".dockerignore").read_bytes()),
            "checkout_commit": expected_source["commit"], "repository": expected_source["repository"],
            "vcs_evidence_kind": "unauthenticated_observed_buildkit_hints",
            "terminal": expected[-1]["id"], "rootfs_output": rootfs_output,
            **({"maintenance_input_hashes": maintenance_hashes} if maintenance_hashes else {}),
            "build_graph_sha256": sha(json.dumps(graph, sort_keys=True, separators=(",", ":")).encode())}


def expected_clickhouse_graph(recipe, platform, dockerignore=None):
    instructions = recipe.decode("utf-8").replace("\\\n", "").splitlines()
    runs = [line[4:] for line in instructions if line.startswith("RUN ")]
    bases = [line.split()[1] for line in instructions if line.startswith("FROM ")]
    if " AS busybox\n" in recipe.decode("utf-8"):
        return expected_clickhouse_busybox_graph(runs, bases, platform, dockerignore)
    mount = "--mount=type=bind,from=packages,source=/packages,target=/packages,ro"
    if len(runs) != 2 or len(bases) != 2 or runs[1].split(None, 1)[0] != mount:
        raise ValueError("Unsupported declared principal recipe template")
    native = {"Architecture": platform.split("/")[1], "OS": "linux"}
    def node(index, body, inputs=None):
        value = {"id": f"step{index}", "op": {"Op": body, "constraints": {}, "platform": native}}
        if inputs:
            value["inputs"] = inputs
        return value
    def run(command, environment, cwd, mounts):
        return {"exec": {"meta": {"args": ["/bin/sh", "-c", command], "cwd": cwd, "env": list(environment),
                                  "removeMountStubsRecursive": True}, "mounts": mounts}}
    return [node(0, {"source": {"identifier": "docker-image://docker.io/" + bases[1]}}),
            node(1, {"source": {"identifier": source_identifier(bases[0])}}),
            node(2, run(runs[0], go_environment(bases[0])[:2] + ["GOTOOLCHAIN=local", "GOPATH=/go",
                                             "TARGETARCH=" + platform.split("/")[1]], "/go", [{"dest": "/"}]),
                 ["step1:0"]),
            node(3, run(runs[1].split(None, 1)[1], ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG=en_US.UTF-8", "LANGUAGE=en_US:en", "LC_ALL=en_US.UTF-8", "TZ=UTC",
                "CLICKHOUSE_CONFIG=/etc/clickhouse-server/config.xml"], "/", [{"dest": "/"},
                {"dest": "/packages", "input": 1, "output": -1, "readonly": True, "selector": "/packages"}]),
                 ["step0:0", "step2:0"]),
            {"id": "step4", "inputs": ["step3:0"], "op": {"Op": {}}}]


def expected_clickhouse_busybox_graph(runs, bases, platform, dockerignore):
    """The closed native compiler/context/three-mount branch introduced by maintenance 8."""
    if len(runs) != 4 or len(bases) != 3 or bases[0] != bases[1] or type(dockerignore) is not bytes:
        raise ValueError("Unsupported declared principal BusyBox recipe template")
    native = {"Architecture": platform.split("/")[1], "OS": "linux"}
    graph = []

    def add(body, inputs=None, *, platform_bound=False, terminal=False):
        op = {"Op": body}
        if not terminal:
            op["constraints"] = {}
        if platform_bound:
            op["platform"] = native
        node = {"id": f"step{len(graph)}", "op": op}
        if inputs:
            node["inputs"] = inputs
        graph.append(node)

    def run(command, environment, cwd="/go"):
        return {"exec": {"meta": {"args": ["/bin/sh", "-c", command], "env": list(environment), "cwd": cwd,
                                  "removeMountStubsRecursive": True}, "mounts": [{"dest": "/"}]}}

    add({"source": {"identifier": source_identifier(bases[-1])}}, platform_bound=True)
    add({"source": {"identifier": source_identifier(bases[0])}}, platform_bound=True)
    add(context_source(dockerignore, [f"{BUSYBOX_DIRECTORY}/{name}" for name in BUSYBOX_FILES]))
    actions = []
    for index, name in enumerate(BUSYBOX_FILES):
        actions.append({"input": 0 if index == 0 else index + 1, "secondaryInput": 1,
                        "output": 0 if index == len(BUSYBOX_FILES) - 1 else -1, "Action": {"copy": {
                            "src": f"/{BUSYBOX_DIRECTORY}/{name}", "dest": "/busybox-helper/", "mode": -1,
                            "followSymlink": True, "dirCopyContents": True, "allowWildcard": True,
                            "allowEmptyWildcard": True, "createDestPath": True, "timestamp": -1}}})
    add({"file": {"actions": actions}}, ["step1:0", "step2:0"])
    add(run(runs[1], base_go_environment(bases[0])), ["step3:0"], platform_bound=True)
    if not runs[2].startswith(BUSYBOX_BUILD_FLAGS + " "):
        raise ValueError("Unsupported declared principal BusyBox offline key mount")
    compile_run = run(runs[2][len(BUSYBOX_BUILD_FLAGS):].lstrip(), base_go_environment(bases[0]))
    compile_run["exec"]["network"] = 2
    compile_run["exec"]["mounts"].append({"input": -1, "dest": "/root/.abuild", "output": -1,
                                          "mountType": 4, "TmpfsOpt": {}})
    add(compile_run, ["step4:0"], platform_bound=True)
    add(run(runs[0], base_go_environment(bases[0]) + ["TARGETARCH=" + platform.split("/")[1]]),
        ["step1:0"], platform_bound=True)
    command = runs[3]
    expected_mounts = ("--mount=type=bind,from=packages,source=/packages,target=/packages,ro", *BUSYBOX_MOUNTS)
    for expected in expected_mounts:
        actual, command = command.lstrip().split(None, 1)
        if actual != expected:
            raise ValueError("Unsupported declared principal BusyBox read-only handoff")
    final = run(command, [*BUSYBOX_ENV, "LANG=en_US.UTF-8", "LANGUAGE=en_US:en", "LC_ALL=en_US.UTF-8", "TZ=UTC",
                         "CLICKHOUSE_CONFIG=/etc/clickhouse-server/config.xml"], cwd="/")
    final["exec"]["mounts"] += [
        {"dest": "/busybox", "input": 1, "output": -1, "readonly": True, "selector": "/out"},
        {"dest": "/busybox-helper", "input": 1, "output": -1, "readonly": True, "selector": "/busybox-helper"},
        {"dest": "/packages", "input": 2, "output": -1, "readonly": True, "selector": "/packages"}]
    add(final, ["step0:0", "step5:0", "step6:0"], platform_bound=True)
    add({}, ["step7:0"], terminal=True)
    return graph


def bind_clickhouse(predicate, *, platform, selected_manifest, root, service_manifest, expected_source, expected_ci):
    """Bind a declared publisher identity; never assert source reproduction or authentication."""
    record = service_manifest["services"]["clickhouse"]
    if record["functional_version"] != "25.8.33.6" or record["base"] != "clickhouse-base":
        raise ValueError("Declared principal release/base differs")
    path = record["dockerfile"]
    recipe = (root / path).read_bytes()
    if sha(recipe) != service_manifest["files"][path]:
        raise ValueError("Declared principal recipe hash differs")
    definition = predicate.get("buildDefinition", {})
    build_type = "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md"
    internal = definition.get("internalParameters", {})
    metadata = predicate.get("runDetails", {}).get("metadata", {}).get("buildkit_metadata", {})
    infos = metadata.get("source", {}).get("infos")
    if definition.get("buildType") != build_type or not isinstance(infos, list) or len(infos) != 1 or \
            infos[0].get("filename") != Path(path).name or infos[0].get("language") != "Dockerfile":
        raise ValueError("Declared principal embedded recipe/provenance missing")
    if base64.b64decode(infos[0]["data"], validate=True) != recipe:
        raise ValueError("Declared principal embedded recipe is stale")
    url = "https://github.com/" + expected_source["repository"]
    external = {"configSource": {"path": Path(path).name}, "request": {"frontend": "dockerfile.v0",
        "locals": [{"name": "context"}, {"name": "dockerfile"}], "root": {"configSource": {"path": Path(path).name},
        "request": {"args": {"vcs:localdir:context": ".", "vcs:localdir:dockerfile": "deploy/service-builds",
        "vcs:revision": expected_source["commit"], "vcs:source": url}}}, "compatibilityVersion": 30}}
    if not typed_equal(definition.get("externalParameters"), external) or metadata.get("vcs", {}).get("revision") != \
            expected_source["commit"] or metadata.get("vcs", {}).get("source") != url or any(
            internal.get("github_" + key) != value for key, value in expected_ci.items()):
        raise ValueError("Declared principal invocation/native CI identity differs")
    dockerignore = (root / ".dockerignore").read_bytes() if " AS busybox\n" in recipe.decode("utf-8") else None
    expected_graph = expected_clickhouse_graph(recipe, platform, dockerignore)
    maintenance_hashes = maintenance_inputs(root, service_manifest, recipe) if len(expected_graph) == 9 else {}
    config = internal.get("buildConfig", {})
    graph = config.get("llbDefinition")
    if not reviewed_graph_equal(graph, expected_graph, service="clickhouse"):
        raise ValueError("Declared principal BuildKit dataflow differs")
    mapping = config.get("digestMapping")
    if not isinstance(mapping, dict) or len(mapping) != len(expected_graph) or \
            set(mapping.values()) != {n["id"] for n in graph} or \
            any(not re.fullmatch(r"sha256:[a-f0-9]{64}", name) for name in mapping):
        raise ValueError("Declared principal node identities differ")
    images = json.loads((root / "requirements/images.json").read_bytes())
    references = [images[name]["reference"] for name in ("clickhouse-base", "golang", "sbom-generator")]
    expected_dependencies = []
    for reference in references:
        image, digest = reference.split("@")
        name, version = image.rsplit(":", 1)
        expected_dependencies.append({"uri": f"pkg:docker/{name}@{version}?digest={digest}&platform=" +
                                      platform.replace("/", "%2F"), "digest": {"sha256": digest[7:]}})
    if not typed_equal(sorted(definition.get("resolvedDependencies", []), key=lambda item: item["uri"]),
                       sorted(expected_dependencies, key=lambda item: item["uri"])):
        raise ValueError("Declared principal official base/tool/platform bindings differ")
    layers = selected_manifest["layers"]
    stacks = metadata.get("layers", {})
    rootfs_output = expected_graph[-2]["id"] + ":0"
    for name, terminal in (("step0:0", False), (rootfs_output, True)):
        choices = stacks.get(name)
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], list) or not choices[0] or \
                len(choices[0]) != len(layers) - (0 if terminal else 1):
            raise ValueError("Declared principal base/rootFS layer chain differs")
        for left, right in zip(choices[0], layers):
            a, b = left.get("mediaType"), right.get("mediaType")
            if not typed_equal(left.get("digest"), right.get("digest")) or type(right.get("size")) is not int or \
                    not typed_equal(left.get("size"), right.get("size")) or \
                    a not in LAYER_TYPES or b not in LAYER_TYPES or a != b and {a, b} != GZIP_TYPES:
                raise ValueError("Declared principal ordered layer descriptor differs")
    return {"claim_kind": "declared_principal_recipe_base_association", "authenticated_provenance": False,
            "publisher_signature": "unverified", "recipe": path, "recipe_sha256": sha(recipe),
            "functional_version": "25.8.33.6", "publisher_base": references[0], "platform": platform,
            "checkout_commit": expected_source["commit"], "repository": expected_source["repository"],
            "ci": expected_ci, "terminal": expected_graph[-1]["id"], "rootfs_output": rootfs_output,
            **({"maintenance_input_hashes": maintenance_hashes} if maintenance_hashes else {}),
            "build_graph_sha256": sha(json.dumps(graph, sort_keys=True, separators=(",", ":")).encode())}


def subject_documents(layout, image_manifest):
    """Read only verified metadata blobs; never unpack a layer or invent an output label."""
    directory = layout.layout_path
    image_key = image_manifest
    if re.fullmatch(r"[a-f0-9]{64}", image_manifest):
        image_manifest = "sha256:" + image_manifest

    def blob(identifier):
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", identifier):
            raise ValueError("Invalid source evidence blob identifier")
        path = directory / "blobs" / "sha256" / identifier[7:]
        if path.stat().st_size > 128 * 1024 * 1024:
            raise ValueError("Source evidence JSON exceeds budget")
        data = path.read_bytes()
        if sha(data) != identifier[7:]:
            raise ValueError("Source evidence blob changed")
        return json.loads(data)

    manifest = blob(image_manifest)
    config = blob(manifest["config"]["digest"])
    provenance, sboms, visited = [], [], set()

    def visit(descriptor):
        identifier = descriptor["digest"]
        if identifier in visited:
            return
        visited.add(identifier)
        document = blob(identifier)
        if "manifests" in document:
            for child in document["manifests"]:
                visit(child)
        elif "layers" in document:
            for layer in document["layers"]:
                if layer.get("mediaType") != "application/vnd.in-toto+json":
                    continue
                statement = blob(layer["digest"])
                if not any(s.get("digest", {}).get("sha256") == image_manifest[7:]
                           for s in statement.get("subject", [])):
                    continue
                record = {"blob": layer["digest"], "statement": statement}
                if statement.get("predicateType") == "https://slsa.dev/provenance/v1":
                    provenance.append(record)
                elif statement.get("predicateType") == "https://spdx.dev/Document":
                    sboms.append(record)

    index = json.loads((directory / "index.json").read_bytes())
    for child in index["manifests"]:
        visit(child)
    if len(provenance) != 1 or len(sboms) != 1 or \
            sboms[0]["statement"]["predicate"] != layout.evidence["sboms"][image_key]:
        raise ValueError("Missing or ambiguous subject-bound source/SBOM document")
    return {"manifest": manifest, "config": config, "provenance": provenance[0], "sbom": sboms[0]}
