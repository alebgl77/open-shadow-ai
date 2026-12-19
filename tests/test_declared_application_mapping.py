"""Synthetic operator mappings never create signatures or upgrade evidence."""

import json
import os
import stat
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.testclient import TestClient
from queue_fakes import admission_fake
from test_evidence_privacy import evidence_sessions as evidence_sessions

from shadai.api import ingestion
from shadai.config import CatalogSettings, get_config, load_config
from shadai.engine.catalog_cache import CatalogCache
from shadai.engine.catalog_loader import build_catalog_index
from shadai.engine.declared_applications import (
    CONFIGURATION_ERROR,
    MAX_CONFIG_BYTES,
    DeclaredApplicationsConfigurationError,
    configured_catalog_matcher,
    load_declared_applications,
)
from shadai.engine.matcher import CatalogMatcher
from shadai.models.catalog import CatalogItemRead
from shadai.models.event import CanonicalEvent
from shadai.workers import ingest

ADAPTERS = [("netskope-application-v1", "casb"), ("zscaler-cloud-nss-web-v1", "proxy")]


def catalog():
    return build_catalog_index([
        CatalogItemRead(catalog_item_id="mapped", canonical_name="Mapped service", category="ai"),
        CatalogItemRead(catalog_item_id="signature", canonical_name="Signature", category="ai",
                        domains=["actual.example.test"], local_ports=[11434]),
        CatalogItemRead(catalog_item_id="shared-a", canonical_name="Shared A", category="ai",
                        domains=["shared.example.test"], url_patterns=["/tie/*"]),
        CatalogItemRead(catalog_item_id="shared-b", canonical_name="Shared B", category="ai",
                        domains=["shared.example.test"], url_patterns=["/tie/*"]),
        CatalogItemRead(catalog_item_id="archived", canonical_name="Archived", category="ai", status="archived"),
    ])


def rule(parser=ADAPTERS[0][0], source=ADAPTERS[0][1], name="Exact Vendor App", target="mapped"):
    return {"parser_version": parser, "source_type": source, "reported_name": name, "catalog_item_id": target}


def document(*rules):
    return {"version": 1, "applications": list(rules) if rules else [rule(*adapter) for adapter in ADAPTERS]}


def write_mapping(tmp_path, content=None):
    path = tmp_path / "operator-map.json"
    path.write_text(json.dumps(document() if content is None else content), encoding="utf-8")
    return path


def mapped_matcher(tmp_path):
    settings = CatalogSettings(declared_applications_path=str(write_mapping(tmp_path)))
    return configured_catalog_matcher(catalog(), settings)


def observation(parser=ADAPTERS[0][0], source=ADAPTERS[0][1], **fields):
    return CanonicalEvent(tenant_id="test-org", collector_id="synthetic", parser_version=parser,
                          source_type=source, service_name="Exact Vendor App", **fields)


@pytest.mark.parametrize(("parser", "source"), ADAPTERS)
def test_exact_adapter_name_associates_observation_without_upgrading_it(tmp_path, parser, source):
    event = observation(parser, source)
    before = event.model_dump()
    match = mapped_matcher(tmp_path).match_event(event)
    assert (match.catalog_item_id, match.matched_field, match.match_confidence) == (
        "mapped", "declared_application", 0.70,
    )
    assert event.model_dump() == before
    assert event.evidence_type == "observation"
    assert event.provider == event.model == ""
    assert event.model_provenance == event.measurement_provenance == "unknown"
    assert event.input_tokens is event.output_tokens is event.cost_usd is None


@pytest.mark.parametrize("fields", [
    {"service_name": "exact vendor app"}, {"service_name": " Exact Vendor App"},
    {"service_name": "Exact Vendor App "}, {"service_name": "Exact Vendor"},
    {"service_name": "Exact Vendor App Enterprise"}, {"service_name": "unknown"},
    {"parser_version": "unknown"}, {"source_type": "proxy"}, {"source_type": "instrumented"},
    {"parser_version": ADAPTERS[1][0]}, {"service_name": "actual.example.test"},
    {"service_name": "https://actual.example.test"},
])
def test_names_and_adapter_scope_are_exact_without_guessing(tmp_path, fields):
    event = observation().model_copy(update=fields)
    assert mapped_matcher(tmp_path).match_event(event) is None


def test_no_configuration_preserves_matching_and_does_not_read_a_file(monkeypatch):
    monkeypatch.setattr("shadai.engine.declared_applications._read_configuration", Mock(side_effect=AssertionError))
    index = catalog()
    assert not load_declared_applications(None, index)
    event = observation()
    configured = configured_catalog_matcher(index, CatalogSettings())
    assert configured.resolve_event(event) == CatalogMatcher(index).resolve_event(event)


@pytest.mark.parametrize("fields", [{"domain": "actual.example.test"}, {"local_port": 11434}])
def test_any_real_signature_prevents_name_fallback_even_below_070(tmp_path, fields):
    match = mapped_matcher(tmp_path).match_event(observation(**fields))
    assert match.catalog_item_id == "signature" and match.matched_field != "declared_application"
    assert match.match_confidence < 0.70


def test_stronger_normal_signature_keeps_its_original_confidence(tmp_path):
    match = mapped_matcher(tmp_path).match_event(observation(*ADAPTERS[1], domain="actual.example.test"))
    assert (match.catalog_item_id, match.matched_field, match.match_confidence) == ("signature", "domain", 0.85)


@pytest.mark.parametrize("fields", [{"domain": "shared.example.test"},
                                          {"url_host": "shared.example.test", "url_path": "/tie/request"}])
def test_normal_ambiguity_is_never_replaced_by_a_name(tmp_path, fields):
    result = mapped_matcher(tmp_path).resolve_event(observation(**fields))
    assert result.match is None and result.ambiguous


@pytest.mark.parametrize("content", [
    None, [], {}, {"version": True, "applications": []}, {"version": 1.0, "applications": []},
    {"version": 2, "applications": []}, {"version": 1, "applications": {}},
    {"version": 1, "applications": [], "extra": "secret"},
    {"version": 1, "applications": [rule()] * 257},
    document(rule(), rule()), document(rule(), rule(target="signature")),
    document({**rule(), "extra": "secret"}),
    document({key: value for key, value in rule().items() if key != "source_type"}),
    document(rule(target="unknown-private-id")), document(rule(target="archived")),
    document(rule(parser=ADAPTERS[0][0], source="proxy")), document(rule(parser="other")),
    document("secret"), document(rule(name=True)), document(rule(name="")), document(rule(name="x" * 2049)),
    document(rule(name="private\nname")), document(rule(name="private\x7fname")),
    document(rule(name="private\x85name")),
    document(rule(name="\ud800")), document(rule(target="x" * 101)),
])
def test_invalid_configurations_fail_atomically_with_fixed_redacted_errors(tmp_path, content):
    path = write_mapping(tmp_path, content if content is not None else "invalid null substitute")
    with pytest.raises(DeclaredApplicationsConfigurationError) as error:
        load_declared_applications(str(path), catalog())
    assert str(error.value) == CONFIGURATION_ERROR
    assert error.value.__suppress_context__


@pytest.mark.parametrize("content", [
    b"{", b"null", b"\xff", b'{"version":1,"version":1,"applications":[]}',
    b'{"version":1,"applications":[],"applications":[]}',
    b'{"version":NaN,"applications":[]}', b'{"version":Infinity,"applications":[]}',
    b'{"version":-Infinity,"applications":[]}',
    b'{"version":1,"applications":[{"parser_version":"netskope-application-v1",'
    b'"source_type":"casb","reported_name":"Exact Vendor App","reported_name":"Exact Vendor App",'
    b'"catalog_item_id":"mapped"}]}',
    b"[" * 1500 + b"]" * 1500,
    b" " * (MAX_CONFIG_BYTES + 1),
], ids=["truncated", "null", "encoding", "duplicate-version", "duplicate-applications", "nan", "infinity",
        "negative-infinity", "duplicate-rule-key", "deep-nesting", "oversized"])
def test_malformed_duplicate_nonfinite_or_oversized_json_is_refused(tmp_path, content):
    path = tmp_path / "private-path.json"
    path.write_bytes(content)
    with pytest.raises(DeclaredApplicationsConfigurationError, match=f"^{CONFIGURATION_ERROR}$"):
        load_declared_applications(str(path), catalog())


def test_file_bounds_and_entry_bounds_accept_the_maximum(tmp_path):
    rules = [rule(name=f"App {number}") for number in range(256)]
    content = json.dumps(document(*rules)).encode()
    assert len(content) < MAX_CONFIG_BYTES
    path = tmp_path / "bounded.json"
    path.write_bytes(content + b" " * (MAX_CONFIG_BYTES - len(content)))
    mapping = load_declared_applications(str(path), catalog())
    assert len(mapping) == 256
    with pytest.raises(TypeError):
        mapping[(ADAPTERS[0][0], ADAPTERS[0][1], "new")] = "mapped"


@pytest.mark.parametrize("kind", ["directory", "missing", "empty"])
def test_nonregular_missing_and_empty_paths_are_refused(tmp_path, kind):
    path = str(tmp_path if kind == "directory" else tmp_path / "missing.json") if kind != "empty" else ""
    with pytest.raises(DeclaredApplicationsConfigurationError, match=f"^{CONFIGURATION_ERROR}$"):
        load_declared_applications(path, catalog())


def test_opened_descriptor_is_rechecked_and_closed(tmp_path, monkeypatch):
    path = write_mapping(tmp_path)
    original = os.fstat
    opened = []

    def replaced(fd):
        opened.append(fd)
        return SimpleNamespace(st_mode=stat.S_IFIFO, st_size=0)

    monkeypatch.setattr("shadai.engine.declared_applications.os.fstat", replaced)
    with pytest.raises(DeclaredApplicationsConfigurationError):
        load_declared_applications(str(path), catalog())
    with pytest.raises(OSError):
        original(opened[0])


def test_read_stays_bounded_if_file_grows_after_stat(tmp_path, monkeypatch):
    path = tmp_path / "growing.json"
    path.write_bytes(b" " * (MAX_CONFIG_BYTES + 1))
    monkeypatch.setattr("shadai.engine.declared_applications.os.fstat",
                        lambda _fd: SimpleNamespace(st_mode=stat.S_IFREG, st_size=0))
    with pytest.raises(DeclaredApplicationsConfigurationError):
        load_declared_applications(str(path), catalog())


def test_public_configmap_symlink_is_allowed(tmp_path):
    source = write_mapping(tmp_path)
    source.chmod(0o644)
    link = tmp_path / "configmap-link.json"
    try:
        link.symlink_to(source)
    except OSError:
        pytest.skip("Host does not allow creating symbolic links")
    assert len(load_declared_applications(str(link), catalog())) == 2


def test_server_setting_contract_accepts_yaml_and_environment(tmp_path, monkeypatch):
    path = write_mapping(tmp_path)
    config = tmp_path / "synthetic-config.yaml"
    config.write_text('catalog:\n  declared_applications_path: "from-yaml.json"\n')
    monkeypatch.delenv("SHADAI_DECLARED_APPLICATIONS_PATH", raising=False)
    assert load_config(str(config)).catalog.declared_applications_path == "from-yaml.json"
    monkeypatch.setenv("SHADAI_DECLARED_APPLICATIONS_PATH", str(path))
    assert load_config(str(config)).catalog.declared_applications_path == str(path)


async def test_cache_refuses_invalid_rules_without_stale_fallback_but_retains_normal_db_fallback(tmp_path, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr("shadai.engine.catalog_cache.time.monotonic", lambda: clock[0])
    path = write_mapping(tmp_path)
    get_config().catalog.declared_applications_path = str(path)
    cache = CatalogCache()
    load = AsyncMock(side_effect=[catalog(), RuntimeError("database unavailable"), catalog(), catalog()])
    first = await cache.get(load)
    clock[0] += get_config().catalog.reload_interval_seconds
    assert await cache.get(load) is first
    path.write_text("private malformed contents")
    clock[0] += get_config().catalog.reload_interval_seconds
    with pytest.raises(DeclaredApplicationsConfigurationError):
        await cache.get(load)
    assert cache._matcher is None
    # A corrected mapping is retried rather than hiding behind the failed reload's TTL.
    write_mapping(tmp_path)
    assert (await cache.get(load)).match_event(observation()).catalog_item_id == "mapped"


def api_fixture(tmp_path, monkeypatch):
    from shadai.main import app

    path = write_mapping(tmp_path)
    get_config().catalog.declared_applications_path = str(path)
    monkeypatch.setattr(ingestion, "boundary_catalog", CatalogCache())
    monkeypatch.setattr(ingestion, "load_boundary_catalog", AsyncMock(return_value=catalog()))
    pipe = SimpleNamespace(xadd=Mock(), execute=AsyncMock())
    redis = admission_fake(SimpleNamespace(pipeline=Mock(return_value=pipe)), pipe)
    monkeypatch.setattr(ingestion, "get_redis", AsyncMock(return_value=redis))
    return TestClient(app), path, pipe


@pytest.mark.parametrize(("parser", "source"), ADAPTERS)
@pytest.mark.parametrize("transient", [False, True])
async def test_actual_api_and_worker_agree_strip_forgery_and_keep_observation(
    tmp_path, monkeypatch, evidence_sessions, parser, source, transient,
):
    client, _path, pipe = api_fixture(tmp_path, monkeypatch)
    event = observation(parser, source, url_path="/private" if transient else "",
                        catalog_match_id="signature", match_field="domain", match_confidence=1,
                        privacy_stamp="a" * 64)
    response = client.post("/api/v1/ingest/events", json={"events": [event.model_dump(mode="json")]},
                           headers={"X-API-Key": get_config().security.agent_api_key})
    assert response.status_code == 202, response.text
    stream, data = pipe.xadd.call_args.args
    assert stream == f"events:{source}"
    queued = CanonicalEvent.model_validate_json(data["data"])
    assert queued.catalog_match_id == ("mapped" if transient else "")
    assert queued.privacy_stamp != "a" * 64 and queued.url_path == ""
    monkeypatch.setattr(ingest, "load_database_catalog", AsyncMock(return_value=catalog()))
    matcher = await ingest.load_ready_matcher(None, settings=get_config().catalog)
    assert matcher.match_event(queued).catalog_item_id == "mapped"
    rows = []
    redis = admission_fake(AsyncMock())
    processor = ingest.EventProcessor(redis, SimpleNamespace(execute=lambda _query, values: rows.extend(values)),
                                      evidence_sessions, matcher)
    await processor(data)
    await processor(data)
    assert len(rows) == 1
    assert rows[0]["catalog_match_id"] == "mapped" and rows[0]["match_field"] == "declared_application"
    assert rows[0]["match_confidence"] == 0.70 and rows[0]["evidence_type"] == "observation"
    assert rows[0]["model"] == rows[0]["provider"] == ""
    assert rows[0]["input_tokens"] is rows[0]["output_tokens"] is rows[0]["cost_usd"] is None


def test_unmapped_external_name_stays_visible_and_unattributed_despite_forged_match(tmp_path, monkeypatch):
    client, _path, pipe = api_fixture(tmp_path, monkeypatch)
    event = observation().model_copy(update={"service_name": "Unmapped Private App", "catalog_match_id": "mapped",
                                             "match_field": "declared_application", "match_confidence": 1,
                                             "privacy_stamp": "a" * 64, "url_path": "/private"})
    response = client.post("/api/v1/ingest/events", json={"events": [event.model_dump(mode="json")]},
                           headers={"X-API-Key": get_config().security.agent_api_key})
    assert response.status_code == 202
    queued = CanonicalEvent.model_validate_json(pipe.xadd.call_args.args[1]["data"])
    assert queued.service_name == "Unmapped Private App" and queued.evidence_type == "observation"
    assert queued.catalog_match_id == queued.match_field == "" and queued.match_confidence == 0
    assert queued.privacy_stamp != "a" * 64


@pytest.mark.parametrize("transient", [False, True])
async def test_invalid_mapping_is_fixed_503_at_api_and_blocks_worker_readiness(tmp_path, monkeypatch, transient):
    client, path, pipe = api_fixture(tmp_path, monkeypatch)
    path.write_text(json.dumps(document(rule(target="private-unknown-target"))))
    event = observation(url_path="/private" if transient else "")
    response = client.post("/api/v1/ingest/events", json={"events": [event.model_dump(mode="json")]},
                           headers={"X-API-Key": get_config().security.agent_api_key})
    assert response.status_code == 503 and response.json() == {"detail": CONFIGURATION_ERROR}
    pipe.xadd.assert_not_called()
    monkeypatch.setattr(ingest, "load_database_catalog", AsyncMock(return_value=catalog()))
    with pytest.raises(DeclaredApplicationsConfigurationError, match=f"^{CONFIGURATION_ERROR}$"):
        await ingest.load_ready_matcher(None, settings=get_config().catalog)
