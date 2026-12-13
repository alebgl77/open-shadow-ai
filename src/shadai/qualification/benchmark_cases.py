"""Synthetic service-presence labels fixed independently of the catalog and its predictions.

Each cycle has 16 positives, 16 ordinary negatives, 4 deliberate collisions and 4 unknowns.
Repetition exercises throughput at a fixed mix. It does not create independent labels.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from shadai.models.event import CanonicalEvent

# Family, source, service present, expected catalog ID (when applicable), observed fields.
# The lab's private inference service is positive even though it has no public catalog ID.
TEMPLATES = (
    ("dns_exact", "dns", True, "chatgpt", {"domain": "CHATGPT.COM."}),
    ("dns_child", "dns", True, "perplexity", {"domain": "edge-{n}.perplexity.ai"}),
    ("proxy_api", "proxy", True, "openai-api", {"url_host": "api.openai.com", "url_path": "/v1/chat/completions"}),
    ("proxy_chat", "proxy", True, "claude", {"url_host": "claude.ai", "url_path": "/v1/messages"}),
    ("proxy_sdk", "proxy", True, "anthropic-api",
     {"url_host": "api.anthropic.com", "user_agent": "anthropic-python/{n}"}),
    ("network_dns", "network", True, "codeium", {"protocol": "DNS", "domain": "windsurf.com"}),
    ("network_tls", "network", True, "grok", {"protocol": "TLS", "sni": "grok.com"}),
    ("network_quic", "network", True, "fal-ai", {"protocol": "QUIC", "sni": "worker-{n}.fal.run"}),
    ("network_http", "network", True, "cursor", {"protocol": "HTTP", "url_host": "cursorapi.com"}),
    ("process_port", "endpoint", True, "ollama", {"process_name": "OLLAMA.EXE", "local_port": 11434}),
    ("process_only", "endpoint", True, "lm-studio", {"process_name": "LM Studio"}),
    ("port_only", "endpoint", True, "ollama", {"local_port": 11434}),
    ("container", "endpoint", True, "vllm", {"container_image": "vllm/vllm-openai:0.{n}"}),
    ("cli_client", "proxy", True, "claude-code", {"user_agent": "claude-code/1.{n}"}),
    ("extension", "browser", True, "grammarly", {"extension_id": "kbfnbcaeplbcioakkpcpgfkobkghlhen"}),
    ("private_inference", "dns", True, None, {"domain": "model-{n}.research.example.test"}),
    # Benign traffic includes related names and requests to unrelated, non-AI services.
    ("dns_office", "dns", False, None, {"domain": "print-{n}.office.example.test"}),
    ("dns_prefix", "dns", False, None, {"domain": "team-{n}-chatgpt.com"}),
    ("dns_suffix", "dns", False, None, {"domain": "chatgpt.com.zone-{n}.example.test"}),
    ("proxy_path", "proxy", False, None, {"url_host": "docs.example.test", "url_path": "/v1/chat/completions"}),
    ("proxy_sdk_elsewhere", "proxy", False, None, {"url_host": "mock.example.test", "user_agent": "openai-python/{n}"}),
    ("proxy_query", "proxy", False, None, {"url_host": "kb.example.test", "url_path": "/?ref=claude.ai"}),
    ("network_shared", "network", False, None, {"protocol": "DNS", "domain": "github.com"}),
    ("network_suffix", "network", False, None, {"protocol": "TLS", "sni": "grok.com.asset-{n}.example.test"}),
    ("network_prefix", "network", False, None, {"protocol": "QUIC", "sni": "notfal.run"}),
    ("network_label", "network", False, None, {"protocol": "HTTP", "url_host": "cursorapi.example.test"}),
    ("generic_web", "endpoint", False, None, {"process_name": "web-{n}", "local_port": 8080}),
    ("generic_dev", "endpoint", False, None, {"local_port": 8000}),
    ("process_suffix", "endpoint", False, None, {"process_name": "ollama-report-{n}.exe"}),
    ("image_namespace", "endpoint", False, None, {"container_image": "reports/ollama:0.{n}"}),
    ("extension_neighbour", "browser", False, None, {"extension_id": "kbfnbcaeplbcioakkpcpgfkobkghlheo"}),
    ("oauth_office", "oauth", False, None, {"oauth_app_id": "office-printer-{n}"}),
    # Known non-AI fixtures reuse a port, a process basename or a container image prefix.
    ("collision_port", "endpoint", False, None, {"process_name": "inventory-agent", "local_port": 11434}),
    ("collision_debug", "endpoint", False, None, {"process_name": "debugger", "local_port": 1234}),
    ("collision_process", "endpoint", False, None, {"process_name": "lms.exe"}),
    ("collision_image", "endpoint", False, None, {"container_image": "ollama/ollama-notes:1.{n}"}),
    # Unknowns stay in coverage, outside precision and recall.
    ("unknown_ip", "network", None, None, {"protocol": "TLS", "dst_ip": "192.0.2.1"}),
    ("unknown_shared", "proxy", None, None, {"url_host": "notion.so"}),
    ("unknown_inventory", "endpoint", None, None, {"software_name": "Lab client {n}"}),
    ("unknown_conflict", "endpoint", None, None,
     {"process_name": "OLLAMA.EXE", "local_port": 11434, "container_image": "vllm/vllm-openai:0.{n}"}),
)
REPETITIONS = 2_500
TOTAL_CASES = len(TEMPLATES) * REPETITIONS


def cases() -> Iterator[tuple[str, CanonicalEvent, bool | None, str | None]]:
    """Interleave the families and vary observations without retaining the event stream."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    for n in range(REPETITIONS):
        for offset, (family, source, truth, expected, fields) in enumerate(TEMPLATES):
            position = n * len(TEMPLATES) + offset
            timestamp = start + timedelta(seconds=position)
            event = CanonicalEvent(
                event_id=uuid5(NAMESPACE_URL, f"urn:open-shadow-ai:benchmark:v1:{family}:{n}"),
                timestamp=timestamp,
                normalized_at=timestamp,
                source_type=source,
                collector_id="benchmark",
                evidence_type="inventory" if source in {"endpoint", "browser", "oauth"} else "observation",
                **{key: value.format(n=n) if isinstance(value, str) else value for key, value in fields.items()},
            )
            yield family, event, truth, expected
