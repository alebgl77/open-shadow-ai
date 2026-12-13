"""Exact laboratory receipt checks and the bounded Docker progress response."""

import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import NAMESPACE_URL, UUID, uuid5

import pytest

from shadai.qualification import fixtures
from shadai.qualification.lab import Laboratory
from shadai.qualification.schemas import QualificationError

MISSING = ("missing", "missing_receipts", "missing_correlations")
EMISSION = datetime(2026, 1, 1, tzinfo=UTC)


async def verify(tmp_path, monkeypatch, accepted, *, events=(), receipts=(), correlations=(), pending=None, batch=()):
    case = "restored-fresh" if pending else "baseline"
    load = {"accepted": len(accepted), "accepted_scoped_ids": accepted}
    (tmp_path / f"{case}-load.json").write_text(json.dumps(load))
    (tmp_path / f"{case}-load-manifest.json").write_text(json.dumps({"batches": ["batch.json"]}))
    (tmp_path / "batch.json").write_text(json.dumps({"events": batch}))
    if pending:
        (tmp_path / "cold-manifest.json").write_text(json.dumps({"pending_fixture": {"pending_event_id": pending}}))

    async def stream(query):
        rows = {
            "SELECT event_id,received_at FROM ingest_receipts": receipts,
            "SELECT event_id FROM correlation_receipts": [(UUID(identifier),) for identifier in correlations],
        }[str(query)]

        async def values():
            for row in rows:
                yield row

        return values()

    @asynccontextmanager
    async def sessions():
        yield SimpleNamespace(stream=stream)

    def clickhouse(query):
        assert query == "SELECT event_id FROM events"
        return [(UUID(identifier),) for identifier in events]

    async def snapshot(redis):
        return {"stages": []}

    monkeypatch.setattr(fixtures, "pipeline_snapshot", snapshot)
    return await fixtures._verify_load(
        sessions, SimpleNamespace(execute=clickhouse), object(), tmp_path, case, "q-test", "collector"
    )


async def test_large_backlog_keeps_exact_private_evidence_and_bounded_progress(tmp_path, monkeypatch):
    accepted = [str(UUID(int=i)) for i in range(100_000)]
    progress = await verify(tmp_path, monkeypatch, accepted)
    private = json.loads((tmp_path / "baseline-verification.json").read_text())
    assert progress["missing_counts"] == dict.fromkeys(MISSING, len(accepted))
    for key in MISSING:
        assert private[key] == accepted
        assert progress[key] == accepted[:32]
    assert len(json.dumps(progress).encode()) < 8192


async def test_each_store_requires_the_exact_ids_and_preserves_physical_duplicates(tmp_path, monkeypatch):
    first, second, third, other = (str(UUID(int=i)) for i in range(4))
    progress = await verify(
        tmp_path, monkeypatch, [first, second, third],
        events=[other, second, second, third],
        receipts=[(UUID(key), EMISSION) for key in (first, other, third)],
        correlations=[first, second, other],
    )
    assert [progress[key] for key in MISSING] == [[first], [second], [third]]
    assert progress["persisted"] == progress["receipts"] == progress["correlation_receipts"] == 2
    assert progress["physical_rows"] == 4 and progress["unique_physical_ids"] == 3
    assert progress == json.loads((tmp_path / "baseline-verification.json").read_text())


async def test_restored_pending_event_must_also_reach_correlation(tmp_path, monkeypatch):
    fresh = [str(UUID(int=i)) for i in range(10)]
    pending = str(UUID(int=10))
    identifiers = [*fresh, pending]
    load = {"accepted": 10, "accepted_scoped_ids": fresh}
    stores = {"events": identifiers, "receipts": [(UUID(key), EMISSION) for key in identifiers]}
    progress = await verify(tmp_path, monkeypatch, fresh, pending=pending, correlations=fresh, **stores)
    assert progress["missing_correlations"] == [pending]
    with pytest.raises(AssertionError):
        Laboratory.verify_fresh_restore(load, progress)
    complete = await verify(tmp_path, monkeypatch, fresh, pending=pending, correlations=identifiers, **stores)
    Laboratory.verify_fresh_restore(load, complete)
    assert "missing_counts" not in complete
    assert complete == json.loads((tmp_path / "restored-fresh-verification.json").read_text())


async def test_scoped_postgres_latency_preserves_clock_order_check(tmp_path, monkeypatch):
    event = {"event_id": str(UUID(int=1)), "timestamp": EMISSION.isoformat()}
    scoped = uuid5(NAMESPACE_URL, json.dumps(["q-test", "collector", event["event_id"]], separators=(",", ":")))
    ids = [str(scoped)]
    stores = {"events": ids, "correlations": ids, "batch": [event]}
    result = await verify(tmp_path, monkeypatch, ids, receipts=[(scoped, EMISSION + timedelta(seconds=2))], **stores)
    assert result["end_to_end_latency_p95_seconds"] == 2
    assert not any(result[key] for key in MISSING)
    with pytest.raises(QualificationError, match="Clock ordering"):
        await verify(tmp_path, monkeypatch, ids, receipts=[(scoped, EMISSION - timedelta(seconds=1))], **stores)
