"""Continuous delivery ownership, immutable binding, and exact admission receipts."""

import gzip
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from continuous_http_fakes import SyntheticHTTPRunner

from shadai.collectors.network import DeliveryError
from shadai.utils import delivery_spool
from shadai.utils.continuous_delivery import (
    ContinuousDelivery,
    ContinuousSpool,
    DeliveryBinding,
    ManagedEventTransport,
)
from shadai.utils.delivery_spool import SpoolError, SpoolFullError


def canonical_batch():
    return json.dumps({"events": [{"event_id": str(uuid4()), "timestamp": datetime.now(UTC).isoformat(),
                                   "collector_id": "collector", "source_type": "instrumented",
                                   "service_name": "app", "provider": "openai", "evidence_type": "usage"}]}).encode()


def wire(ack=None, status=202):
    def handler(request):
        if request.url.path.endswith("/config"):
            return httpx.Response(200, json={"legacy": False, "tenant_id": "tenant", "collector_id": "collector",
                                             "allowed_source_types": ["instrumented"], "ingestion_max_age_days": 7})
        return httpx.Response(status, json=ack if ack is not None else {"received": 1, "tenant_id": "tenant"})
    result = ManagedEventTransport("https://synthetic.test", "outbound-synthetic-key", source_type="instrumented",
                                   http_runner=SyntheticHTTPRunner(handler))
    assert result.discover_binding("collector")
    return result


@pytest.fixture
def private_directory(tmp_path, monkeypatch):
    # DB semantics are isolated from inherited unsafe Windows sandbox ancestors only.
    # The separate Linux proof exercises all real guards without this monkeypatch.
    if delivery_spool.os.name == "nt":
        monkeypatch.setattr(delivery_spool, "_private_ancestors", lambda path: None)
    return tmp_path / "private"


def binding(transport=None, **changes):
    transport = transport or wire()
    return DeliveryBinding(transport.endpoint, "collector", "tenant", "otlp", "v1", **changes)


def test_restart_checkpoint_binding_and_single_owner(private_directory):
    configuration = binding()
    spool = ContinuousSpool(private_directory, binding=configuration)
    payload = canonical_batch()
    spool.enqueue_many([payload])
    spool.set_checkpoint({"cursor": "synthetic-page", "events": 1})
    with pytest.raises(SpoolError, match="spool_owner_busy"):
        ContinuousSpool(private_directory, binding=configuration)
    spool.close()
    with ContinuousSpool(private_directory, binding=configuration) as resumed:
        assert resumed.get_checkpoint() == {"cursor": "synthetic-page", "events": 1}
        [batch] = resumed.claim(limit=1)
        assert batch.payload == payload
    with pytest.raises(SpoolError, match="spool_binding_mismatch"):
        ContinuousSpool(private_directory, binding=binding(service_name="different"))


@pytest.mark.parametrize("ack", [{}, {"received": True, "tenant_id": "tenant"},
                                 {"received": 2, "tenant_id": "tenant"}, {"received": 1},
                                 {"received": 1, "tenant_id": "wrong"}, {"received": "1", "tenant_id": "tenant"}])
def test_uncertain_ack_retains_durable_batch(private_directory, ack):
    transport = wire(ack)
    with ContinuousSpool(private_directory, binding=binding(transport)) as spool:
        spool.enqueue_many([canonical_batch()])
        delivery = ContinuousDelivery(transport, spool)
        assert delivery.flush_once() == 0
        assert spool.stats()["pending"] == 1
        assert spool.stats().get("delivered", 0) == 0


def test_exact_ack_removes_only_claimed_batch(private_directory):
    transport = wire()
    with ContinuousSpool(private_directory, binding=binding(transport)) as spool:
        spool.enqueue_many([canonical_batch()])
        assert ContinuousDelivery(transport, spool).flush_once() == 1
        assert spool.stats()["batches"] == 0


@pytest.mark.parametrize("compressed_phase", ["config", "ack"])
def test_core_gzip_config_or_ack_never_releases_pending_metadata(private_directory, compressed_phase):
    transport = wire()
    requests, encoded_reads = [], []

    class EncodedBody(httpx.SyncByteStream):
        def __init__(self, value):
            self.value = value

        def __iter__(self):
            encoded_reads.append(compressed_phase)
            yield self.value

    def handler(request):
        config = request.url.path.endswith("/config")
        phase = "config" if config else "ack"
        requests.append(phase)
        value = ({"legacy": False, "tenant_id": "tenant", "collector_id": "collector",
                  "allowed_source_types": ["instrumented"], "ingestion_max_age_days": 7}
                 if config else {"received": 1, "tenant_id": "tenant"})
        payload = json.dumps(value).encode()
        headers = {}
        if phase == compressed_phase:
            payload = gzip.compress(payload)
            headers["Content-Encoding"] = "gzip"
        stream = EncodedBody(payload) if phase == compressed_phase else httpx.ByteStream(payload)
        return httpx.Response(200 if config else 202, headers=headers, stream=stream)

    transport.http_runner = SyntheticHTTPRunner(handler)
    if compressed_phase == "config":
        transport.key_loader = lambda: "rotated-synthetic-key"
    with ContinuousSpool(private_directory, binding=binding(transport)) as spool:
        spool.enqueue_many([canonical_batch()])
        assert ContinuousDelivery(transport, spool).flush_once() == 0
        assert spool.stats()["pending"] == 1 and spool.stats().get("delivered", 0) == 0
        assert requests == [compressed_phase]
        assert encoded_reads == []


def test_partial_full_retains_prefix_and_does_not_move_checkpoint(private_directory):
    with ContinuousSpool(private_directory, binding=binding(), max_batches=1) as spool:
        spool.set_checkpoint({"cursor": "before"})
        with pytest.raises(SpoolFullError):
            spool.enqueue_many([canonical_batch(), canonical_batch()])
        assert spool.stats()["queued_events"] == 1
        assert spool.get_checkpoint() == {"cursor": "before"}


@pytest.mark.parametrize("change", [{"prompt": "never persist"}, {"url_path": "/secret"},
                                    {"resource": {"user": "private"}}])
def test_nonallowlisted_event_never_enters_spool(private_directory, change):
    value = json.loads(canonical_batch())
    value["events"][0].update(change)
    with ContinuousSpool(private_directory, binding=binding()) as spool:
        with pytest.raises(DeliveryError, match="invalid_canonical_batch"):
            spool.enqueue_many([json.dumps(value).encode()])
        assert spool.stats()["batches"] == 0


def test_checkpoint_bound_and_legacy_database_refused(private_directory):
    with ContinuousSpool(private_directory, binding=binding()) as spool:
        with pytest.raises(ValueError):
            spool.set_checkpoint({"cursor": "x" * 8192})
        with pytest.raises(ValueError):
            spool.set_checkpoint({"value": float("nan")})
    other = private_directory.parent / "old"
    delivery_spool.DurableSpool(other).close()
    with pytest.raises(SpoolError, match="spool_binding_mismatch"):
        ContinuousSpool(other, binding=binding())


@pytest.mark.parametrize("reply", [b"[]", b"not json", b'{"received":1,"received":1,"tenant_id":"tenant"}',
                                   b'{"received":1,"tenant_id":"tenant","extra":"' + b"x" * 8192 + b'"}'])
def test_managed_ack_requires_bounded_unambiguous_json(reply):
    transport = wire()
    transport.http_runner = SyntheticHTTPRunner(lambda request: httpx.Response(202, content=reply))
    with pytest.raises(DeliveryError, match="invalid_response"):
        transport.send(canonical_batch())


@pytest.mark.parametrize("invalid", ["legacy", "missing-tenant", "wrong-collector", "wrong-scope", "bool-age"])
def test_discovery_rejects_unknown_managed_binding(invalid):
    configuration = {"legacy": False, "tenant_id": "tenant", "collector_id": "collector",
                     "allowed_source_types": ["instrumented"], "ingestion_max_age_days": 7}
    if invalid == "legacy":
        configuration["legacy"] = True
    elif invalid == "missing-tenant":
        configuration.pop("tenant_id")
    elif invalid == "wrong-collector":
        configuration["collector_id"] = "other"
    elif invalid == "wrong-scope":
        configuration["allowed_source_types"] = ["network"]
    else:
        configuration["ingestion_max_age_days"] = True
    transport = ManagedEventTransport("https://synthetic.test", "synthetic", source_type="instrumented",
                                     http_runner=SyntheticHTTPRunner(
                                         lambda request: httpx.Response(200, json=configuration)))
    with pytest.raises(DeliveryError, match="invalid_response"):
        transport.discover_binding("collector")


@pytest.mark.parametrize("value", [{1: "stringified key"}, {"number": 2**64}, {"object": object()},
                                   {"number": float("inf")}])
def test_checkpoint_only_accepts_bounded_native_finite_json(private_directory, value):
    with ContinuousSpool(private_directory, binding=binding()) as spool:
        with pytest.raises(ValueError):
            spool.set_checkpoint(value)
        assert spool.get_checkpoint() is None


@pytest.mark.asyncio
async def test_authenticated_config_discovery_adds_tenant_without_changing_old_fields(monkeypatch):
    from shadai.api import agent

    monkeypatch.setattr(agent, "get_config", lambda: SimpleNamespace(
        tenant_id="synthetic-tenant", retention=SimpleNamespace(ingestion_max_age_days=7)))
    principal = SimpleNamespace(legacy=False, collector_id="collector", allowed_source_types={"instrumented"})
    response = await agent.get_agent_config(principal)
    assert response["tenant_id"] == "synthetic-tenant"
    assert response["collector_id"] == "collector" and response["legacy"] is False
    assert response["allowed_source_types"] == ["instrumented"]
