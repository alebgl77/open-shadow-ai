"""Live Compose acceptance: HTTP -> Redis -> workers -> ClickHouse and PostgreSQL."""

from __future__ import annotations

import gzip
import json
import subprocess
import time
import uuid
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

api = "http://127.0.0.1:8443"
key = Path("secrets/agent_api_key.txt").read_text().strip()
event_id = str(uuid.uuid4())
directory_id = str(uuid.uuid4())
timestamp = datetime.now(UTC).isoformat()
events = [
    {
        "event_id": event_id,
        "timestamp": timestamp,
        "source_type": "dns",
        "collector_id": "ci-dns",
        "domain": "chatgpt.com",
        "src_ip": "192.0.2.10",
    },
    {
        "event_id": directory_id,
        "timestamp": timestamp,
        "source_type": "directory",
        "evidence_type": "inventory",
        "collector_id": "ci-ad",
        "identity_provider": "active_directory",
        "identity_object_id": str(uuid.uuid4()),
        "device_id": "ci-managed-device",
        "hostname": "ci-device.example.test",
    },
]


class EntryAssets(HTMLParser):
    """Discover the actual entry files without depending on Vite's hashed filenames."""

    def __init__(self):
        super().__init__()
        self.paths: set[str] = set()

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "script" and attributes.get("type") == "module":
            path = attributes.get("src")
        elif tag == "link" and attributes.get("rel") == "stylesheet":
            path = attributes.get("href")
        else:
            return
        if path and path.startswith("/assets/"):
            self.paths.add(path)


def check_frontend_assets(origin: str) -> None:
    assets = EntryAssets()
    with urlopen(origin + "/demo", timeout=10) as response:
        assert response.headers.get_content_type() == "text/html"
        assets.feed(response.read().decode("utf-8"))
    assets.close()
    for extension in (".js", ".css"):
        assert any(path.endswith(extension) for path in assets.paths), f"Missing {extension} entry on /demo"

    for path in sorted(assets.paths):
        with urlopen(Request(origin + path, headers={"Accept-Encoding": "identity"}), timeout=10) as response:
            types = {"text/css"} if path.endswith(".css") else {"application/javascript", "text/javascript"}
            assert response.headers.get_content_type() in types, f"Unexpected content type: {path}"
            assert not response.headers.get("Content-Encoding"), path
            original = response.read()
            assert original, f"Empty asset: {path}"
        if len(original) < 1024:
            continue
        with urlopen(Request(origin + path, headers={"Accept-Encoding": "gzip"}), timeout=10) as response:
            assert response.headers.get("Content-Encoding") == "gzip", f"Missing gzip: {path}"
            assert "accept-encoding" in response.headers.get("Vary", "").lower(), f"Missing Vary: {path}"
            assert gzip.decompress(response.read()) == original, f"Corrupted asset: {path}"

    try:
        with urlopen(origin + "/assets/missing-build-file.js", timeout=10):
            raise AssertionError("Missing build asset served the SPA fallback")
    except HTTPError as error:
        assert error.code == 404, error.code


def query(service: str, command: list[str]) -> str:
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", service, *command], capture_output=True, text=True, check=True, timeout=20
    )
    return result.stdout.strip()


with urlopen(api + "/ready", timeout=10) as response:
    assert response.status == 200
with urlopen("http://127.0.0.1:3000/health", timeout=10) as response:
    assert response.status == 200
check_frontend_assets("http://127.0.0.1:3000")
payload = json.dumps({"events": events}).encode()
try:
    urlopen(
        Request(api + "/api/v1/ingest/events", data=payload, headers={"Content-Type": "application/json"}), timeout=10
    )
except HTTPError as error:
    assert error.code in {401, 403}
else:
    raise AssertionError("Unauthenticated ingestion was accepted")
request = Request(
    api + "/api/v1/ingest/events", data=payload, headers={"Content-Type": "application/json", "X-API-Key": key}
)
with urlopen(request, timeout=10) as response:
    assert response.status in {200, 201, 202}

deadline = time.monotonic() + 100
while time.monotonic() < deadline:
    # UUIDs are generated locally; SQL contains no user-controlled strings.
    sql = f"SELECT count() FROM shadai.events WHERE event_id IN ('{event_id}','{directory_id}')"
    count = query(
        "clickhouse",
        [
            "sh",
            "-c",
            'clickhouse-client --user shadai --password "$(cat /run/secrets/ch_password)" --query "$1"',
            "sh",
            sql,
        ],
    )
    if int(count) >= 2:
        break
    time.sleep(2)
else:
    raise AssertionError("Events did not reach ClickHouse")
# PostgreSQL schema must exist and workers should persist a catalog detection.
while time.monotonic() < deadline:
    count = query("postgres", ["psql", "-U", "shadai", "-d", "shadai", "-Atc", "SELECT count(*) FROM detections"])
    if int(count) > 0:
        break
    time.sleep(2)
else:
    raise AssertionError("Matched event did not become a PostgreSQL detection")
print("PASS: protected ingestion, readiness, frontend, queue pipeline, event storage, detection persistence")
