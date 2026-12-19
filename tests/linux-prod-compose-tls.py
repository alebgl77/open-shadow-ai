"""Explicit synthetic Docker lab. No host ports, vendor requests or user files.

Run through test_linux_production_compose.py with SHADAI_LINUX_PRODUCTION_DOCKER=1.
Build the unchanged frontend recipe first; supply its local tag using
SHADAI_PRODUCTION_TEST_FRONTEND_IMAGE. The Python peer/client image is also an
explicit local input, SHADAI_PRODUCTION_TEST_PYTHON_IMAGE. Neither is pulled here.
"""

import datetime
import hashlib
import ipaddress
import json
import os
import subprocess
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from shadai.deploy.production_compose import render

PEER = '''import json, os
import uvicorn
request_count = 0
async def app(scope, receive, send):
    global request_count
    if scope["type"] != "http":
        return
    if scope["method"] == "GET" and scope["path"] == "/api/synthetic-request-count":
        await send({"type":"http.response.start", "status":200, "headers":[(b"content-type", b"application/json")]})
        await send({"type":"http.response.body", "body":str(request_count).encode()})
        return
    request_count += 1
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    response = json.dumps({"path": scope["path"], "query": scope["query_string"].decode(),
                           "scheme": scope["scheme"], "client": scope["client"][0],
                           "headers": dict((k.decode(), v.decode()) for k,v in scope["headers"]),
                           "body": body.decode()}).encode()
    headers = [(b"content-type", b"application/json")]
    if scope["scheme"] == "https":
        headers.append((b"set-cookie", b"synthetic_session=proof; Secure; HttpOnly; SameSite=Lax"))
    await send({"type":"http.response.start", "status":200, "headers":headers})
    await send({"type":"http.response.body", "body":response})
uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8443")),
            proxy_headers=True, forwarded_allow_ips=os.environ.get("TLS_IP", ""),
            access_log=False, log_level="critical")
'''

CLIENT = '''import http.client, json, socket, ssl, sys, time
CA = "/fixture/core-ca.pem"
CONSOLE = "console.example.test"
ZSCALER = "zscaler.example.test"
context = ssl.create_default_context(cafile=CA)
def request(host=CONSOLE, authority=None, path="/api/header-proof?code=private-query-canary", method="GET", body=None,
            extra=None, ctx=context):
    raw = socket.create_connection((CONSOLE, 8443), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname=host)
    data = b"" if body is None else body.encode()
    headers = {"Host": authority or host, "Connection": "close", "Content-Length": str(len(data))}
    headers.update(extra or {})
    wire = (method + " " + path + " HTTP/1.1\\r\\n" + "".join(k+": "+v+"\\r\\n" for k,v in headers.items())
            + "\\r\\n").encode() + data
    sock.sendall(wire)
    response = http.client.HTTPResponse(sock, method=method)
    response.begin()
    result = response.status, dict(response.getheaders()), response.read()
    sock.close()
    return result
phase = sys.argv[1]
if phase == "core":
    for attempt in range(30):
        try:
            status, headers, body = request(extra={"X-Forwarded-For":"198.51.100.77", "X-Forwarded-Proto":"http",
                                                  "X-Forwarded-Host":"attacker.invalid", "Forwarded":"for=attacker"})
            assert status == 200
            data = json.loads(body)
            assert data["path"] == "/api/header-proof" and data["query"] == "code=private-query-canary"
            assert data["scheme"] == "https" and data["client"] != "198.51.100.77"
            assert data["headers"]["host"] == CONSOLE and data["headers"]["x-forwarded-proto"] == "https"
            assert "forwarded" not in data["headers"] and "x-forwarded-host" not in data["headers"]
            assert "Secure" in headers["set-cookie"]
            break
        except (OSError, AssertionError, http.client.HTTPException):
            if attempt == 29: raise
            time.sleep(.2)
    status, _, body = request(path="/api/synthetic-request-count")
    assert status == 200
    before = json.loads(body)
    assert type(before) is int
    raw = socket.create_connection((CONSOLE, 8443), timeout=5)
    with context.wrap_socket(raw, server_hostname=CONSOLE) as sock:
        sock.sendall(b"GET /api/header-proof HTTP/1.1\\r\\nHost: attacker.invalid\\r\\nConnection: close\\r\\n"
                     b"Content-Length: 0\\r\\n\\r\\n")
        response = http.client.HTTPResponse(sock)
        try:
            response.begin()
        except http.client.RemoteDisconnected as exc:
            assert type(exc) is http.client.RemoteDisconnected
        else:
            assert response.status in (421, 404)
    status, _, body = request(path="/api/synthetic-request-count")
    assert status == 200
    after = json.loads(body)
    assert type(after) is int and after == before
    assert request(authority=ZSCALER)[0] == 421
    assert request(host=ZSCALER, authority=CONSOLE)[0] == 421
    unknown_sni_context = ssl.create_default_context(cafile=CA)
    unknown_sni_context.check_hostname = False
    assert unknown_sni_context.verify_mode == ssl.CERT_REQUIRED
    with socket.create_connection((CONSOLE, 8443), timeout=5) as raw:
        with unknown_sni_context.wrap_socket(raw, server_hostname="unknown.example.test",
                                             do_handshake_on_connect=False) as sock:
            try:
                sock.do_handshake()
            except ssl.SSLCertVerificationError:
                raise
            except ssl.SSLError as exc:
                assert exc.reason == "TLSV1_UNRECOGNIZED_NAME"
            else:
                raise AssertionError("unknown SNI handshake accepted")
    try:
        request(ctx=ssl.create_default_context())
        raise AssertionError("untrusted local CA accepted")
    except ssl.SSLError:
        pass
    assert request(path="/")[0] == 200
    assert request(host=ZSCALER, path="/health")[0] == 404
    assert request(host=ZSCALER, path="/api/v1/casb/zscaler/web")[0] == 405
    assert request(host=ZSCALER, path="/api/v1/casb/zscaler/web", method="POST", body="early-canary")[0] == 502
elif phase == "collector":
    for attempt in range(30):
        status, _, body = request(host=ZSCALER, path="/api/v1/casb/zscaler/web", method="POST",
                                  body="synthetic-body-canary", extra={"X-API-Key":"synthetic-key-canary"})
        if status == 200:
            data = json.loads(body)
            assert data["body"] == "synthetic-body-canary"
            assert data["headers"]["x-api-key"] == "synthetic-key-canary"
            break
        assert status == 502
        time.sleep(.5)
    else:
        raise AssertionError("late collector DNS did not recover")
    for method in ("GET", "PUT", "DELETE", "OPTIONS", "HEAD"):
        assert request(host=ZSCALER, path="/api/v1/casb/zscaler/web", method=method)[0] == 405
    for path in ("/", "/api/v1/casb/zscaler/web/", "/api/v1/otlp", "/health"):
        assert request(host=ZSCALER, path=path, method="POST", body="route-canary")[0] == 404
    assert request(host=ZSCALER, path="/api/v1/casb/zscaler/web", method="POST", body="",
                   extra={"Content-Length":str(2*1024*1024+1)})[0] == 413
print("verified TLS " + phase + " passed")
'''


def _certificates(directory: Path):
    """Fresh local CA plus three intermediates exercises a real >4KiB chain."""
    now = datetime.datetime.now(datetime.UTC)
    previous_key = previous_name = None
    certificates = []
    for index in range(5):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Synthetic Docker TLS fixture {index}")])
        builder = (x509.CertificateBuilder().subject_name(name).issuer_name(previous_name or name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(minutes=1))
                   .not_valid_after(now + datetime.timedelta(hours=2))
                   .add_extension(x509.BasicConstraints(ca=index < 4, path_length=None), critical=True))
        if index == 4:
            builder = builder.add_extension(x509.SubjectAlternativeName([
                x509.DNSName("console.example.test"), x509.DNSName("zscaler.example.test")]), critical=False)
        certificate = builder.sign(previous_key or key, hashes.SHA256())
        certificates.append(certificate.public_bytes(serialization.Encoding.PEM))
        previous_key, previous_name = key, name
    (directory / "core-ca.pem").write_bytes(certificates[0])
    (directory / "fullchain.pem").write_bytes(b"".join(reversed(certificates)))
    (directory / "privatekey.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    assert (directory / "fullchain.pem").stat().st_size > 4096


def qualify(config, revision, source_root, tmp_path):
    image = os.environ["SHADAI_PRODUCTION_TEST_FRONTEND_IMAGE"]
    python_image = os.environ["SHADAI_PRODUCTION_TEST_PYTHON_IMAGE"]
    token = "codex-linux-tls-" + uuid.uuid4().hex[:16]
    label = "io.shadai.synthetic-proof=" + token
    containers = []
    volume_created = network_created = False

    def docker(*arguments, check=True):
        process = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=90)
        if check and process.returncode:
            # Fixture-only stdout/stderr; no user credentials or vendor processes exist.
            raise AssertionError(f"docker {arguments[0]} failed: {process.stdout} {process.stderr}")
        return (process.stdout + (process.stderr if arguments[0] == "logs" else "")).strip()

    def run(name, *arguments):
        identifier = docker("create", "--pull=never", "--name", token + "-" + name,
                            "--label", label, *arguments)
        containers.append(identifier)
        docker("start", identifier)
        return identifier

    def owned(kind, identifier):
        state = json.loads(docker(kind, "inspect", identifier))[0]
        labels = state.get("Config", {}).get("Labels") if kind == "container" else state.get("Labels")
        assert (labels or {}).get("io.shadai.synthetic-proof") == token
        return state

    try:
        assert json.loads(docker("version", "--format", "{{json .Server}}"))["Os"] == "linux"
        image_state = json.loads(docker("image", "inspect", image))[0]
        python_image = json.loads(docker("image", "inspect", python_image))[0]["Id"]
        assert image_state["Config"]["User"] == "101"
        image = image_state["Id"]
        docker("network", "create", "--internal", "--label", label, token)
        network_created = True
        network = owned("network", token)
        subnet = ipaddress.ip_network(network["IPAM"]["Config"][0]["Subnet"])
        tls_ip = str(subnet.network_address + 4)
        docker("volume", "create", "--label", label, token)
        volume_created = True
        _certificates(tmp_path)
        rendered = render(config, revision, source_root)
        (tmp_path / "nginx.conf").write_text(rendered["nginx/production.conf"], encoding="utf-8")
        (tmp_path / "peer.py").write_text(PEER, encoding="utf-8")
        (tmp_path / "client.py").write_text(CLIENT, encoding="utf-8")
        # Compose config is genuinely resolved by the installed Docker Compose;
        # file paths remain release-relative and survive independent relocation.
        for directory in (tmp_path / "release-one", tmp_path / "relocated release"):
            directory.mkdir()
            (directory / "compose.production.json").write_text(rendered["compose.production.json"], encoding="utf-8")
            resolved = json.loads(docker("compose", "--env-file", os.devnull, "--project-directory", str(directory),
                                         "-f", str(directory / "compose.production.json"), "--profile", "netskope",
                                         "--profile", "zscaler", "config", "--format", "json"))
            assert set(resolved["services"]) == set(json.loads(rendered["compose.production.json"])["services"])
            assert resolved["services"]["api"]["build"]["context"].replace("\\", "/").endswith("/source")
        setup = run("setup", "--network", "none", "--user", "0:0", "--entrypoint", "python",
                    "-v", token + ":/fixture", python_image, "-c", "import time; time.sleep(600)")
        for name in ("core-ca.pem", "fullchain.pem", "privatekey.pem", "nginx.conf", "peer.py", "client.py"):
            docker("cp", str(tmp_path / name), setup + ":/fixture/" + name)
        docker("exec", setup, "python", "-c", "import os; from pathlib import Path; "
               "[(os.chown(p,101,101),os.chmod(p,0o400 if p.name=='privatekey.pem' else 0o444)) "
               "for p in Path('/fixture').iterdir()]; os.chmod('/fixture',0o755)")
        api = run("api", "--network", token, "--ip", str(subnet.network_address + 3), "--network-alias", "api",
                  "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user", "10001:10001",
                  "-v", token + ":/fixture:ro", "-e", "TLS_IP=" + tls_ip,
                  "--entrypoint", "python", python_image, "/fixture/peer.py")
        frontend = run("frontend", "--network", token, "--ip", str(subnet.network_address + 2),
                       "--network-alias", "frontend", "--read-only", "--cap-drop=ALL",
                       "--security-opt=no-new-privileges:true", "--tmpfs", "/tmp", image)
        # Standard paths use own Linux volume file subpaths, with real ownership
        # and permissions; no Windows ACL behavior is treated as POSIX evidence.
        tls = run("tls", "--network", token, "--ip", tls_ip, "--network-alias", config["public_host"],
                  "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user", "101:101",
                  "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m", "--init", "-v", token + ":/fixture:ro",
                  "--mount", f"type=volume,source={token},target=/run/secrets/tls_fullchain,"
                  "volume-subpath=fullchain.pem,readonly",
                  "--mount", f"type=volume,source={token},target=/run/secrets/tls_privatekey,"
                  "volume-subpath=privatekey.pem,readonly",
                  "--mount", f"type=volume,source={token},target=/etc/nginx/nginx.conf,"
                  "volume-subpath=nginx.conf,readonly",
                  "--entrypoint", "nginx", image, "-g", "daemon off;")

        def client(phase):
            identifier = run("client-" + phase, "--network", token, "--read-only", "--cap-drop=ALL",
                             "--security-opt=no-new-privileges:true", "--user", "10001:10001",
                             "-v", token + ":/fixture:ro", "--entrypoint", "python", python_image,
                             "/fixture/client.py", phase)
            assert docker("wait", identifier) == "0", docker("logs", identifier)
            print(docker("logs", identifier))

        client("core")
        assert owned("container", tls)["State"]["Running"]
        docker("exec", tls, "nginx", "-t", "-q")
        run("zscaler", "--network", token, "--network-alias", "zscaler-collector", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true", "--user", "10001:10001", "-v", token + ":/fixture:ro",
            "-e", "PORT=4318", "--entrypoint", "python", python_image, "/fixture/peer.py")
        client("collector")
        state = owned("container", tls)
        assert state["HostConfig"]["ReadonlyRootfs"] and state["HostConfig"]["CapDrop"] == ["ALL"]
        assert not state["HostConfig"].get("CapAdd") and not state["HostConfig"].get("PortBindings")
        assert not state["HostConfig"]["Privileged"] and state["Config"]["User"] == "101:101"
        assert all(not mount["RW"] for mount in state["Mounts"])
        status = docker("exec", tls, "cat", "/proc/1/status")
        assert "CapEff:\t0000000000000000" in status and "NoNewPrivs:\t1" in status
        metadata = docker("exec", tls, "stat", "-c", "%u:%g:%a:%s", "/run/secrets/tls_privatekey")
        assert metadata.startswith("101:101:400:")
        for container in (api, frontend, tls):
            logs = docker("logs", container)
            for canary in ("private-query-canary", "synthetic-body-canary", "synthetic-key-canary", "early-canary"):
                assert canary not in logs
        print(json.dumps({"frontend_image_id": image, "frontend_recipe_sha256": hashlib.sha256(
            (source_root / "frontend/Dockerfile").read_bytes()).hexdigest(), "tls_key_metadata": metadata,
            "fullchain_bytes": (tmp_path / "fullchain.pem").stat().st_size, "cleanup_label": label}, sort_keys=True))
    except Exception:
        for identifier in containers:
            print("synthetic fixture diagnostics", identifier[:12], docker("logs", identifier, check=False))
        raise
    finally:
        for identifier in reversed(containers):
            owned("container", identifier)
            docker("rm", "--force", identifier)
        if volume_created:
            owned("volume", token)
            docker("volume", "rm", token)
        if network_created:
            owned("network", token)
            docker("network", "rm", token)
