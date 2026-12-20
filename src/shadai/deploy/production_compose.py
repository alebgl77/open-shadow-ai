"""Deterministic Linux production topology from the qualified public Compose recipes.

No Docker, network, environment or credential reads occur here. The caller validates
the public configuration and supplies an exported, verified Git source snapshot.
"""

import copy
import json
import re
from pathlib import Path

import yaml

CORE = (
    "postgres", "clickhouse", "redis", "migrate", "api", "ingest-worker",
    "correlation-worker", "purge-worker", "frontend",
)
COLLECTORS = ("netskope-prepare", "netskope-collector", "zscaler-prepare", "zscaler-collector")
CORE_SECRETS = ("pg_password", "redis_password", "ch_password", "jwt_secret", "encryption_key", "agent_api_key")
COLLECTOR_SECRETS = ("netskope-api-key", "netskope-vendor-token", "zscaler-api-key", "zscaler-ingress-key")


def _role(name: str) -> str:
    if name in {"frontend", "tls-edge"}:
        return "frontend"
    if name in {"migrate", "api"}:
        return "api"
    if name.endswith("-worker"):
        return "worker"
    if name in COLLECTORS:
        return "collector"
    return name


def _replace(value, substitutions: dict[str, str]):
    if isinstance(value, dict):
        return {key: _replace(item, substitutions) for key, item in value.items()}
    if isinstance(value, list):
        return [_replace(item, substitutions) for item in value]
    if isinstance(value, str):
        for before, after in substitutions.items():
            value = value.replace(before, after)
        if "${" in value:
            raise ValueError("unresolved source Compose interpolation")
    return value


def _nginx(public_host: str, zscaler_host: str) -> str:
    # Full main config deliberately bypasses upstream entrypoint/config mutations.
    # The variable upstream defers optional collector DNS until its profile starts.
    return """pid /tmp/nginx.pid;
error_log /dev/stderr warn;
worker_processes auto;
events { worker_connections 1024; }
http {
    access_log off;
    # Upstream errors can include the URI, OAuth codes or vendor payload details.
    error_log /dev/null;
    server_tokens off;
    client_body_temp_path /tmp/client_temp;
    proxy_temp_path /tmp/proxy_temp;
    fastcgi_temp_path /tmp/fastcgi_temp;
    uwsgi_temp_path /tmp/uwsgi_temp;
    scgi_temp_path /tmp/scgi_temp;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;
    ssl_certificate /run/secrets/tls_fullchain;
    ssl_certificate_key /run/secrets/tls_privatekey;
    resolver 127.0.0.11 valid=10s ipv6=off;
    resolver_timeout 3s;
    map $http_host $console_authority {
        default 0;
        "PUBLIC_HOST" 1;
        "PUBLIC_HOST:443" 1;
        "PUBLIC_HOST:8443" 1;
    }
    map $http_host $zscaler_authority {
        default 0;
        "ZSCALER_HOST" 1;
        "ZSCALER_HOST:443" 1;
    }
    server {
        listen 8443 ssl default_server;
        server_name _;
        ssl_reject_handshake on;
        return 444;
    }
    server {
        listen 8443 ssl;
        server_name PUBLIC_HOST;
        if ($ssl_server_name != "PUBLIC_HOST") { return 421; }
        if ($console_authority = 0) { return 421; }
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy no-referrer always;
        proxy_set_header Host "PUBLIC_HOST";
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Forwarded "";
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header X-Forwarded-Port "";
        proxy_connect_timeout 5s;
        proxy_read_timeout 60s;
        location /api/ { proxy_pass http://api:8443; }
        location / { proxy_pass http://frontend:8080; }
    }
    server {
        listen 8443 ssl;
        server_name ZSCALER_HOST;
        if ($ssl_server_name != "ZSCALER_HOST") { return 421; }
        if ($zscaler_authority = 0) { return 421; }
        client_max_body_size 2m;
        client_body_timeout 15s;
        location = /api/v1/casb/zscaler/web {
            if ($request_method != POST) { return 405; }
            set $zscaler_backend zscaler-collector:4318;
            proxy_pass http://$zscaler_backend;
            proxy_set_header Host "ZSCALER_HOST";
            proxy_set_header X-API-Key $http_x_api_key;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header Forwarded "";
            proxy_set_header X-Forwarded-Host "";
            proxy_set_header X-Forwarded-Port "";
            proxy_request_buffering off;
            proxy_buffering off;
            proxy_connect_timeout 3s;
            proxy_send_timeout 15s;
            proxy_read_timeout 30s;
        }
        location / { return 404; }
    }
}
""".replace("PUBLIC_HOST", public_host).replace("ZSCALER_HOST", zscaler_host)


def render(config: dict, revision: str, source_root: Path) -> dict[str, str | bytes]:
    """Return fixed release-relative public files; ``config`` is normalized v1."""
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("revision must be a full lowercase Git SHA")
    # DNS names enter nginx syntax. Keep this boundary defensive even for callers
    # that bypass the bundle validator; arbitrary strings never become directives.
    for key in ("public_host", "zscaler_host"):
        if not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9-]+)*\.[a-z0-9-]+", config[key]):
            raise ValueError("invalid production host")
    base = yaml.safe_load((source_root / "docker-compose.yml").read_text(encoding="utf-8"))
    telemetry = yaml.safe_load((source_root / "docker-compose.telemetry.yml").read_text(encoding="utf-8"))
    services = {name: copy.deepcopy(base["services"][name]) for name in CORE}
    services.update({name: copy.deepcopy(telemetry["services"][name]) for name in COLLECTORS})
    for name, service in services.items():
        service.pop("ports", None)
        service["image"] = f"shadai-production/{config['deployment_id']}-{_role(name)}:{revision}"
        service["pull_policy"] = "never"
        service["build"]["context"] = "./source/frontend" if name == "frontend" else "./source"
        for index, volume in enumerate(service.get("volumes", [])):
            if volume.startswith("./config:"):
                continue
            elif volume.startswith("./"):
                if not volume.startswith(("./catalog:", "./docker/", "./migrations/")):
                    raise ValueError("unexpected public source bind")
                service["volumes"][index] = "./source/" + volume[2:]
    substitutions = {
        "${SHADAI_TENANT_ID:-default}": config["tenant_id"],
        "${CORS_ORIGINS:-[]}": json.dumps([f"https://{config['public_host']}"], separators=(",", ":")),
        "${SESSION_COOKIE_SECURE:-auto}": "true",
        "${SHADAI_EDGE_FRONTEND_IP:-172.30.0.2}": config["edge_frontend_ip"],
        "${SHADAI_EDGE_API_IP:-172.30.0.3}": config["edge_api_ip"],
        "${ZSCALER_COLLECTOR_ID:-zscaler-web}": config["zscaler_collector_id"],
        "${ZSCALER_FEED_ID:-web-feed}": config["zscaler_feed_id"],
        "${NETSKOPE_COLLECTOR_ID:-netskope-applications}": config["netskope_collector_id"],
        "${NETSKOPE_VENDOR_ORIGIN:-https://tenant.example.test}": config["netskope_origin"],
        "${NETSKOPE_START_EPOCH:-}": str(config["netskope_start_epoch"]),
        "${SHADAI_CONTINUOUS_API_URL:?Set an HTTPS core API origin reachable from collectors}":
            f"https://{config['public_host']}:8443",
    }
    services = _replace(services, substitutions)
    services["api"]["environment"]["FORWARDED_ALLOW_IPS"] = config["edge_tls_ip"]
    for name in ("netskope-collector", "zscaler-collector"):
        if config.get("use_core_ca", False):
            services[name]["volumes"].append("./certificates/core-ca.pem:/run/ca/core-ca.pem:ro")
            services[name]["command"] += ["--ca-file", "/run/ca/core-ca.pem"]
    services["netskope-collector"]["command"] += ["--site-id", config["netskope_site_id"]]
    if config.get("use_netskope_ca", False):
        services["netskope-collector"]["volumes"].append("./certificates/netskope-ca.pem:/run/ca/netskope-ca.pem:ro")
        services["netskope-collector"]["command"] += ["--vendor-ca-file", "/run/ca/netskope-ca.pem"]
    services["tls-edge"] = {
        "image": f"shadai-production/{config['deployment_id']}-frontend:{revision}",
        "build": copy.deepcopy(services["frontend"]["build"]),
        "pull_policy": "never", "user": "101:101", "init": True, "restart": "unless-stopped",
        "entrypoint": ["nginx", "-g", "daemon off;"], "command": [],
        "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=64m"],
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "ports": ["443:8443"],
        "networks": {
            "edge": {"ipv4_address": config["edge_tls_ip"]},
            "telemetry-egress": {"aliases": [config["public_host"]]},
        },
        "volumes": ["./nginx/production.conf:/etc/nginx/nginx.conf:ro"],
        "secrets": ["tls_fullchain", "tls_privatekey"],
        "depends_on": {"api": {"condition": "service_healthy"}, "frontend": {"condition": "service_healthy"}},
        "healthcheck": {"test": ["CMD", "nginx", "-t", "-q"], "interval": "15s", "timeout": "5s", "retries": 4},
    }
    secret_sources = {**base["secrets"], **telemetry["secrets"]}
    secrets = {name: copy.deepcopy(secret_sources[name]) for name in (*CORE_SECRETS, *COLLECTOR_SECRETS)}
    secrets.update({"tls_fullchain": {"file": "./secrets/tls/fullchain.pem"},
                    "tls_privatekey": {"file": "./secrets/tls/privatekey.pem"}})
    deployment = {
        "name": f"shadai-{config['deployment_id']}", "services": services, "secrets": secrets,
        "volumes": {name: {"name": f"shadai-{config['deployment_id']}-{name}"}
                    for name in ("pg_data", "ch_data", "redis_data", "netskope-state", "zscaler-state")},
        "networks": {"backend": {"internal": True},
                     "edge": {"internal": True, "ipam": {"config": [{"subnet": config["edge_subnet"]}]}},
                     "telemetry-egress": {}},
    }
    application = yaml.safe_load((source_root / "config/shadai.yaml.example").read_text(encoding="utf-8"))
    application["tenant_id"] = config["tenant_id"]
    application["server"]["cors_origins"] = [f"https://{config['public_host']}"]
    application["server"]["session_cookie_secure"] = True
    result = {
        "compose.production.json": json.dumps(deployment, sort_keys=True, indent=2) + "\n",
        "nginx/production.conf": _nginx(config["public_host"], config["zscaler_host"]),
        "config/shadai.yaml": yaml.safe_dump(application, sort_keys=False),
        "config/sources.yaml": "sources: []\n",
    }
    if config.get("declared_applications"):
        path = "/app/config/declared-applications.json"
        for name in ("api", "ingest-worker"):
            services[name]["environment"]["SHADAI_DECLARED_APPLICATIONS_PATH"] = path
        result["compose.production.json"] = json.dumps(deployment, sort_keys=True, indent=2) + "\n"
        result["config/declared-applications.json"] = json.dumps(
            {"version": 1, "applications": config["declared_applications"]}, sort_keys=True, indent=2) + "\n"
    return result
