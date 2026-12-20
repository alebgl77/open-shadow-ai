"""Synthetic-only demo contracts and opt-in disposable Docker runtime proof."""

import http.client
import json
import os
import re
import subprocess
import time
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.demo.yml"
NGINX = ROOT / "deploy/demo/nginx.conf"


def test_demo_is_one_public_source_build_without_credentials_or_backend():
    text = COMPOSE.read_text(encoding="utf-8")
    document = yaml.safe_load(text)
    assert document["name"] == "shadai-community-demo"
    assert set(document) == {"name", "services", "networks"}
    assert set(document["services"]) == {"frontend"}
    frontend = document["services"]["frontend"]
    assert frontend["build"] == {"context": "./frontend", "dockerfile": "Dockerfile"}
    assert frontend["image"] == "shadai-community-demo:local"
    assert frontend["pull_policy"] == "build"
    assert frontend["ports"] == [{"target": 8080, "published": "8080", "host_ip": "127.0.0.1", "protocol": "tcp"}]
    assert frontend["networks"] == ["demo"]
    assert document["networks"] == {"demo": {"driver": "bridge"}}
    assert not ({"env_file", "environment", "secrets", "depends_on", "profiles", "network_mode",
                 "privileged", "cap_add", "devices", "extra_hosts", "configs"} & frontend.keys())
    assert "${" not in text
    assert frontend["volumes"] == [{
        "type": "bind", "source": "./deploy/demo/nginx.conf", "target": "/etc/nginx/nginx.conf",
        "read_only": True, "bind": {"create_host_path": False},
    }]


def test_demo_runs_immutable_unprivileged_nginx_without_entrypoint_hooks():
    frontend = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["frontend"]
    assert frontend["user"] == "101:101"
    assert frontend["read_only"] is True
    assert frontend["cap_drop"] == ["ALL"]
    assert frontend["security_opt"] == ["no-new-privileges:true"]
    assert frontend["tmpfs"] == ["/tmp:rw,noexec,nosuid,size=32m,mode=1777"]
    assert frontend["entrypoint"] == ["nginx", "-c", "/etc/nginx/nginx.conf", "-g", "daemon off;"]
    assert frontend["command"] == []
    assert frontend["healthcheck"]["test"] == ["CMD", "wget", "-q", "--spider", "http://127.0.0.1:8080/healthz"]


def test_demo_nginx_blocks_api_and_browser_connections_and_preserves_static_spa_contract():
    text = NGINX.read_text(encoding="utf-8")
    assert not re.search(r"\b(proxy_pass|upstream|resolver|fastcgi_pass|uwsgi_pass|scgi_pass)\b", text)
    assert "pid /tmp/nginx.pid;" in text
    for directory in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        assert re.search(rf"{directory}_temp_path /tmp/", text)
    for location in ("= /api", "^~ /api/"):
        block = re.search(r"location " + re.escape(location) + r"\s*\{([^}]+)\}", text).group(1)
        assert "default_type application/json;" in block
        assert "return 404" in block
    runtime = re.search(r"location = /runtime-mode\.js\s*\{([^}]+)\}", text).group(1)
    assert "default_type application/javascript;" in runtime
    assert "window.__SHADAI_DEMO_ONLY__ = true;" in runtime
    assert "expires -1;" in runtime
    assert "try_files $uri $uri/ /index.html;" in text
    assert "try_files $uri =404;" in text
    assert "connect-src 'none'" in text
    assert "script-src 'self'" in text
    assert "font-src 'self'" in text
    assert "style-src 'self' 'unsafe-inline'" in text
    assert "img-src 'self' data:" in text
    assert "frame-ancestors 'none'" in text
    assert "always;" in text


def _docker(*arguments, check=True):
    result = subprocess.run(["docker", *arguments], cwd=ROOT, text=True, capture_output=True, timeout=120)
    if check and result.returncode:
        raise AssertionError(f"docker {' '.join(arguments[:5])}: {result.stderr[-3000:]}")
    return result


def _request(port, path, method="GET"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
    finally:
        connection.close()


def _owned_ids(kind, token):
    command = (("ps", "--all", "--quiet", "--no-trunc") if kind == "container"
               else ("network", "ls", "--quiet", "--no-trunc"))
    result = _docker(*command, "--filter", f"label=io.shadai.community-demo-proof={token}")
    identifiers = result.stdout.split()
    for identifier in identifiers:
        detail = json.loads(_docker("inspect", identifier).stdout)[0]
        labels = detail["Config"]["Labels"] if kind == "container" else detail["Labels"]
        assert labels["io.shadai.community-demo-proof"] == token
        assert labels["com.docker.compose.project"] == token
    return identifiers


def _remove_owned(token):
    for identifier in _owned_ids("container", token):
        _docker("rm", "--force", identifier)
    for identifier in _owned_ids("network", token):
        _docker("network", "rm", identifier)



def test_owned_resource_discovery_rejects_another_project(monkeypatch):
    token = "shadai-demo-proof-unit"
    responses = iter([
        "exact-id\n",
        json.dumps([{"Config": {"Labels": {
            "io.shadai.community-demo-proof": token, "com.docker.compose.project": "another-project",
        }}}]),
    ])
    monkeypatch.setattr(__name__ + "._docker", lambda *arguments: type("Result", (), {"stdout": next(responses)})())
    with pytest.raises(AssertionError):
        _owned_ids("container", token)


def test_owned_cleanup_uses_exact_ids_in_container_then_network_order(monkeypatch):
    calls = []
    monkeypatch.setattr(__name__ + "._owned_ids", lambda kind, token: [kind + "-exact-id"])
    monkeypatch.setattr(__name__ + "._docker", lambda *arguments: calls.append(arguments))
    _remove_owned("shadai-demo-proof-unit")
    assert calls == [("rm", "--force", "container-exact-id"), ("network", "rm", "network-exact-id")]

def test_actual_demo_container_runtime(tmp_path):
    if os.environ.get("SHADAI_COMMUNITY_DEMO_DOCKER") != "1":
        pytest.skip("explicit isolated Docker demo proof opt-in")
    image = os.environ.get("SHADAI_COMMUNITY_DEMO_IMAGE_ID", "")
    assert re.fullmatch(r"sha256:[a-f0-9]{64}", image), "supply the current maintained source build's exact image ID"
    token = "shadai-demo-proof-" + uuid.uuid4().hex[:12]
    document = json.loads(_docker("compose", "-f", str(COMPOSE), "config", "--format", "json").stdout)
    assert set(document["services"]) == {"frontend"}
    document["name"] = token
    frontend = document["services"]["frontend"]
    frontend.pop("build")
    frontend["image"] = image
    frontend["pull_policy"] = "never"
    frontend["ports"][0]["published"] = "0"
    frontend["labels"] = {"io.shadai.community-demo-proof": token}
    document["networks"]["demo"]["name"] = token + "-demo"
    document["networks"]["demo"]["labels"] = {"io.shadai.community-demo-proof": token}
    fixture = tmp_path / "compose.demo-proof.json"
    fixture.write_text(json.dumps(document), encoding="utf-8")
    try:
        _docker("compose", "--project-name", token, "-f", str(fixture),
                "up", "--detach", "--no-build", "--pull", "never")
        identifiers = _owned_ids("container", token)
        assert len(identifiers) == 1
        identifier = identifiers[0]
        detail = json.loads(_docker("inspect", identifier).stdout)[0]
        assert detail["Image"] == image
        assert detail["Config"]["User"] == "101:101"
        image_config = json.loads(_docker("image", "inspect", image).stdout)[0]["Config"]
        assert detail["Config"]["Env"] == image_config["Env"]
        host = detail["HostConfig"]
        assert host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"] and not host["CapAdd"]
        assert host["SecurityOpt"] == ["no-new-privileges:true"]
        assert not host["Privileged"] and not host["Devices"]
        assert set(host["Tmpfs"]) == {"/tmp"}
        assert len(detail["Mounts"]) == 1
        assert detail["Mounts"][0]["Destination"] == "/etc/nginx/nginx.conf"
        assert detail["Mounts"][0]["RW"] is False
        networks = list(detail["NetworkSettings"]["Networks"].values())
        assert len(networks) == 1
        network = json.loads(_docker("network", "inspect", networks[0]["NetworkID"]).stdout)[0]
        assert network["Driver"] == "bridge" and network["Internal"] is False
        assert network["Name"] == token + "-demo"
        assert networks[0]["Gateway"]
        assert set(network["Containers"]) == {identifier}
        proc = _docker("exec", identifier, "cat", "/proc/1/status").stdout
        assert re.search(r"^Uid:\s+101\s+101\s+101\s+101$", proc, re.MULTILINE)
        assert re.search(r"^CapEff:\s+0+$", proc, re.MULTILINE)
        assert re.search(r"^NoNewPrivs:\s+1$", proc, re.MULTILINE)
        assert _docker("exec", identifier, "touch", "/etc/demo-proof-write", check=False).returncode != 0
        _docker("exec", identifier, "nginx", "-t", "-q", "-c", "/etc/nginx/nginx.conf")
        assert set(host["PortBindings"]) == {"8080/tcp"}
        assert host["PortBindings"]["8080/tcp"] == [{"HostIp": "127.0.0.1", "HostPort": "0"}]
        assert set(detail["NetworkSettings"]["Ports"]) == {"8080/tcp"}
        binding = detail["NetworkSettings"]["Ports"]["8080/tcp"]
        assert len(binding) == 1 and binding[0]["HostIp"] == "127.0.0.1"
        port = int(binding[0]["HostPort"])
        for attempt in range(30):
            try:
                status, _, _ = _request(port, "/healthz")
                if status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            pytest.fail("isolated demo nginx did not become ready")
        status, headers, html = _request(port, "/")
        assert status == 200 and "text/html" in headers["content-type"]
        assert "connect-src 'none'" in headers["content-security-policy"]
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        status, headers, body = _request(port, "/runtime-mode.js?proof=uncached")
        assert status == 200 and body == b"window.__SHADAI_DEMO_ONLY__ = true;\n"
        assert "javascript" in headers["content-type"] and "no-cache" in headers["cache-control"]
        assert "connect-src 'none'" in headers["content-security-policy"]
        assert b'/runtime-mode.js' in html
        for path in ("/governance", "/shadow/deep-link?sample=synthetic"):
            status, _, body = _request(port, path)
            assert status == 200 and body == html
        assets = re.findall(rb'(?:src|href)="(/assets/[^\"]+)"', html)
        assert assets, "maintained frontend build must provide actual assets"
        for asset in assets:
            status, _, body = _request(port, asset.decode())
            assert status == 200 and body
        for method in ("GET", "POST", "HEAD"):
            for path in ("/api", "/api/", "/api/v1/auth/session", "/api/v1/events?tenant=synthetic"):
                status, headers, body = _request(port, path, method)
                assert status == 404 and "application/json" in headers["content-type"]
                assert "connect-src 'none'" in headers["content-security-policy"]
                assert body == (b"" if method == "HEAD" else b'{"error":"community_demo_only"}\n')
        status, headers, _ = _request(port, "/assets/missing-proof.js")
        assert status == 404 and "connect-src 'none'" in headers["content-security-policy"]
        print(f"demo runtime proof image={image} project={token} loopback_port={port}")
    finally:
        _remove_owned(token)
    assert not _owned_ids("container", token)
    assert not _owned_ids("network", token)
