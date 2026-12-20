"""Production renderer contracts and opt-in disposable Linux Docker TLS proof."""

import ast
import copy
import http.client
import importlib.util
import io
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from shadai.deploy.production_compose import COLLECTORS, CORE, render

ROOT = Path(__file__).resolve().parents[1]
REVISION = "3fe56d4d0de37a6c4f7a05331ed7d88604b5af53"


@pytest.fixture
def production_config():
    return {
        "version": 1, "deployment_id": "synthetic-linux", "public_host": "console.example.test",
        "zscaler_host": "zscaler.example.test", "netskope_origin": "https://tenant.example.test",
        "netskope_start_epoch": 1700000000, "netskope_collector_id": "netskope-test",
        "netskope_site_id": "test-site", "zscaler_collector_id": "zscaler-test", "zscaler_feed_id": "test-feed",
        "tenant_id": "c49dfbb4-12be-4671-a1b0-a399f22c78ee", "edge_subnet": "172.30.0.0/24",
        "edge_frontend_ip": "172.30.0.2", "edge_api_ip": "172.30.0.3", "edge_tls_ip": "172.30.0.4",
        "use_core_ca": False, "use_netskope_ca": False,
    }


def test_render_is_deterministic_public_and_relocatable(production_config, tmp_path, monkeypatch):
    before = copy.deepcopy(production_config)
    result = render(production_config, REVISION, ROOT)
    monkeypatch.setenv("SHADAI_TENANT_ID", "must-never-enter-the-render")
    monkeypatch.setenv("SHADAI_BIND_ADDRESS", "203.0.113.99")
    relocated = tmp_path / "different export"
    relocated.mkdir()
    for name in ("docker-compose.yml", "docker-compose.telemetry.yml", "config/shadai.yaml.example"):
        destination = relocated / name
        destination.parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    assert render(production_config, REVISION, relocated) == result
    assert production_config == before
    assert set(result) == {
        "compose.production.json", "nginx/production.conf", "config/shadai.yaml", "config/sources.yaml",
    }
    assert "${" not in result["compose.production.json"]
    assert str(ROOT) not in result["compose.production.json"]
    app = yaml.safe_load(result["config/shadai.yaml"])
    assert app["tenant_id"] == production_config["tenant_id"]
    assert app["server"]["session_cookie_secure"] is True
    assert app["server"]["cors_origins"] == ["https://console.example.test"]
    assert yaml.safe_load(result["config/sources.yaml"]) == {"sources": []}


def test_source_contract_security_store_readiness_and_builds_preserved(production_config):
    base = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    telemetry = yaml.safe_load((ROOT / "docker-compose.telemetry.yml").read_text())
    document = json.loads(render(production_config, REVISION, ROOT)["compose.production.json"])
    services = document["services"]
    assert set(services) == {*CORE, *COLLECTORS, "tls-edge"}
    for name in (*CORE, *COLLECTORS):
        source = (base if name in CORE else telemetry)["services"][name]
        service = services[name]
        for key in ("read_only", "cap_drop", "cap_add", "security_opt", "user", "restart", "init",
                    "healthcheck", "profiles"):
            assert service.get(key) == source.get(key), (name, key)
        if name in CORE:
            assert service.get("depends_on") == source.get("depends_on")
        assert service["image"].startswith("shadai-production/synthetic-linux-")
        assert service["image"].endswith(":" + REVISION)
        assert service["pull_policy"] == "never"
        assert service["build"]["context"] == ("./source/frontend" if name == "frontend" else "./source")
        assert service["build"].get("dockerfile") == source["build"].get("dockerfile")
        assert not service.get("env_file")
        assert "ports" not in service
    assert services["api"]["image"] == services["migrate"]["image"]
    assert len({services[name]["image"] for name in ("ingest-worker", "correlation-worker", "purge-worker")}) == 1
    assert services["frontend"]["image"] == services["tls-edge"]["image"]
    assert document["name"] == "shadai-synthetic-linux"
    assert set(document["volumes"]) == {"pg_data", "ch_data", "redis_data", "netskope-state", "zscaler-state"}
    assert all(v["name"].startswith("shadai-synthetic-linux-") for v in document["volumes"].values())
    assert document["networks"]["backend"]["internal"]
    assert document["networks"]["edge"]["internal"]
    assert "./source/catalog:/app/catalog:ro" in services["api"]["volumes"]
    assert "./config:/app/config:ro" in services["api"]["volumes"]
    assert all(not value.startswith("./docker/") for value in services["clickhouse"]["volumes"])


def test_only_tls_public_core_trust_exact_collector_isolation(production_config):
    document = json.loads(render(production_config, REVISION, ROOT)["compose.production.json"])
    services = document["services"]
    tls = services["tls-edge"]
    assert tls["ports"] == ["443:8443"]
    assert tls["user"] == "101:101" and tls["read_only"] and tls["cap_drop"] == ["ALL"]
    assert "cap_add" not in tls
    assert tls["entrypoint"] == ["nginx", "-g", "daemon off;"] and tls["command"] == []
    assert tls["networks"]["edge"]["ipv4_address"] == "172.30.0.4"
    assert tls["networks"]["telemetry-egress"]["aliases"] == ["console.example.test"]
    assert set(tls["depends_on"]) == {"api", "frontend"}
    assert tls["healthcheck"]["test"] == ["CMD", "nginx", "-t", "-q"]
    assert services["api"]["environment"]["FORWARDED_ALLOW_IPS"] == "172.30.0.4"
    assert services["api"]["environment"]["SESSION_COOKIE_SECURE"] == "true"
    for name in COLLECTORS:
        service = services[name]
        assert not service.get("environment")
        if name.endswith("-prepare"):
            assert service["network_mode"] == "none"
            assert set(service["cap_add"]) == {"CHOWN", "DAC_OVERRIDE"}
            assert set(service["secrets"]).isdisjoint(services["api"]["secrets"])
        else:
            assert not service.get("secrets")
            assert service["user"] == "10001:10001"
            command = service["command"]
            assert command[command.index("--api-url") + 1] == "https://console.example.test:8443"
            assert "--allow-http-loopback" not in command and "--ca-file" not in command
    assert set(document["secrets"]) == {
        "pg_password", "redis_password", "ch_password", "jwt_secret", "encryption_key", "agent_api_key",
        "netskope-api-key", "netskope-vendor-token", "zscaler-api-key", "zscaler-ingress-key",
        "tls_fullchain", "tls_privatekey",
    }
    assert document["secrets"]["tls_privatekey"]["file"] == "./secrets/tls/privatekey.pem"
    fixture = ast.parse((ROOT / "tests/linux-prod-compose-tls.py").read_text())
    tls_call = next(node for node in ast.walk(fixture) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name) and node.func.id == "run"
                    and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == "tls")
    arguments = eval(compile(ast.Expression(tls_call), "<synthetic TLS argv>", "eval"), {
        "run": lambda *args: args, "token": "unit-owned-volume", "tls_ip": "172.30.0.4",
        "config": production_config, "image": "unit-qualified-image",
    })
    assert [arguments[index + 1] for index, value in enumerate(arguments) if value == "-v"] == [
        "unit-owned-volume:/fixture:ro", "unit-owned-volume:/run/secrets:ro",
    ]
    assert not any(isinstance(node, ast.Constant) and isinstance(node.value, str) and "volume-subpath" in node.value
                   for node in ast.walk(fixture))
    assert arguments[arguments.index("--entrypoint") + 1:] == (
        "nginx", "unit-qualified-image", "-c", "/fixture/nginx.conf", "-g", "daemon off;",
    )


@pytest.mark.parametrize("core_ca,vendor_ca", [(True, False), (False, True), (True, True)])
def test_optional_public_ca_trust_is_explicit_and_scoped(production_config, core_ca, vendor_ca):
    production_config.update(use_core_ca=core_ca, use_netskope_ca=vendor_ca)
    services = json.loads(render(production_config, REVISION, ROOT)["compose.production.json"])["services"]
    for name in ("netskope-collector", "zscaler-collector"):
        assert ("--ca-file" in services[name]["command"]) == core_ca
        assert ("./certificates/core-ca.pem:/run/ca/core-ca.pem:ro" in services[name]["volumes"]) == core_ca
    netskope = services["netskope-collector"]
    assert ("--vendor-ca-file" in netskope["command"]) == vendor_ca
    assert ("./certificates/netskope-ca.pem:/run/ca/netskope-ca.pem:ro" in netskope["volumes"]) == vendor_ca
    assert "--vendor-ca-file" not in services["zscaler-collector"]["command"]


@pytest.mark.parametrize("revision", ["main", "a" * 39, "a" * 41, "A" * 40, "a" * 39 + "$", None])
def test_revision_rejects_noncanonical_tags(production_config, revision):
    with pytest.raises(ValueError, match="Git SHA"):
        render(production_config, revision, ROOT)


@pytest.mark.parametrize("host", ["foo;return 200", "example.test\ninclude /tmp/a;", "${ENV}.test", "x\".test"])
def test_host_cannot_inject_nginx_directives(production_config, host):
    production_config["public_host"] = host
    with pytest.raises(ValueError, match="host"):
        render(production_config, REVISION, ROOT)


def test_unrecognized_source_substitution_fails_closed(production_config, tmp_path):
    shutil.copyfile(ROOT / "docker-compose.telemetry.yml", tmp_path / "docker-compose.telemetry.yml")
    (tmp_path / "docker-compose.yml").write_text(
        (ROOT / "docker-compose.yml").read_text().replace("${CORS_ORIGINS:-[]}", "${NEW_UNREVIEWED_VAR}"))
    with pytest.raises(ValueError, match="unresolved"):
        render(production_config, REVISION, tmp_path)


def test_declared_application_mapping_is_immutable_and_scoped(production_config):
    production_config["declared_applications"] = [{"parser_version": "netskope-v1", "source_type": "casb",
                                                "reported_name": "Synthetic Tool", "catalog_item_id": "test-catalog"}]
    result = render(production_config, REVISION, ROOT)
    mapping = json.loads(result["config/declared-applications.json"])
    assert mapping == {"version": 1, "applications": production_config["declared_applications"]}
    services = json.loads(result["compose.production.json"])["services"]
    assert {name for name, service in services.items()
            if service.get("environment", {}).get("SHADAI_DECLARED_APPLICATIONS_PATH")} == {"api", "ingest-worker"}


def test_actual_linux_docker_compose_and_tls(production_config, tmp_path):
    if os.environ.get("SHADAI_LINUX_PRODUCTION_DOCKER") != "1":
        pytest.skip("explicit isolated Linux Docker production TLS proof opt-in")
    spec = importlib.util.spec_from_file_location("linux_prod_tls", ROOT / "tests/linux-prod-compose-tls.py")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    helper.qualify(production_config, REVISION, ROOT, tmp_path)


def test_tls_fixture_head_rejection_expects_no_body():
    """HEAD has Content-Length metadata but deliberately no response body."""
    spec = importlib.util.spec_from_file_location("linux_prod_tls", ROOT / "tests/linux-prod-compose-tls.py")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    request = next(node for node in ast.parse(helper.CLIENT).body
                   if isinstance(node, ast.FunctionDef) and node.name == "request")
    response = io.BytesIO(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 150\r\nConnection: close\r\n\r\n")
    connection = SimpleNamespace(makefile=lambda mode: response, sendall=lambda data: None, close=lambda: None)
    context = SimpleNamespace(wrap_socket=lambda raw, **kwargs: raw)
    namespace = {"http": http, "socket": SimpleNamespace(create_connection=lambda *args, **kwargs: connection),
                 "CONSOLE": "console.example.test", "context": context}
    exec(compile(ast.Module(body=[request], type_ignores=[]), "<synthetic TLS client>", "exec"), namespace)
    status, headers, body = namespace["request"](method="HEAD")
    assert status == 405 and headers["Content-Length"] == "150" and body == b""
