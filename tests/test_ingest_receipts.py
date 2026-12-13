"""Receipt writes are transactional even when a worker is interrupted."""

import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from sqlalchemy import event as sqlalchemy_event
from test_evidence_privacy import evidence_sessions as evidence_sessions

from shadai.engine.catalog_loader import build_catalog_index
from shadai.engine.matcher import CatalogMatcher
from shadai.models.catalog import CatalogItemRead
from shadai.models.event import CanonicalEvent
from shadai.models.receipts import IngestReceiptORM
from shadai.utils.queue_admission import QUEUE_ADMIT
from shadai.workers.ingest import EventProcessor


async def test_one_receipt_statement_per_delivery_including_retries(evidence_sessions):
    statements = []

    def observe(connection, cursor, statement, parameters, context, executemany):
        if "ingest_receipts" in statement:
            statements.append(statement)

    sqlalchemy_event.listen(evidence_sessions.kw["bind"].sync_engine, "before_cursor_execute", observe)
    clickhouse = Mock()
    processor = EventProcessor(AsyncMock(), clickhouse, evidence_sessions, CatalogMatcher(build_catalog_index([])))
    data = {"data": CanonicalEvent(tenant_id="test-org", domain="unmatched.test").model_dump_json()}
    await processor(data)
    await processor(data)
    assert len(statements) == 2
    assert all("ON CONFLICT" in statement and "RETURNING" in statement for statement in statements)
    clickhouse.execute.assert_called_once()


async def test_cancellation_during_enqueue_releases_claim_for_retry(evidence_sessions):
    item = CatalogItemRead(catalog_item_id="tool", canonical_name="Tool", category="ai", domains=["tool.test"])
    event = CanonicalEvent(tenant_id="test-org", domain="tool.test")
    data = {"data": event.model_dump_json()}
    redis, clickhouse = AsyncMock(), Mock()
    processor = EventProcessor(redis, clickhouse, evidence_sessions, CatalogMatcher(build_catalog_index([item])))

    async def cancel_before_confirmation(script, *args):
        assert script == QUEUE_ADMIT
        async with evidence_sessions() as reader:
            assert await reader.get(IngestReceiptORM, event.event_id) is None
        asyncio.current_task().cancel()
        await asyncio.sleep(0)

    redis.eval.side_effect = cancel_before_confirmation
    with pytest.raises(asyncio.CancelledError):
        await asyncio.create_task(processor(data))
    async with evidence_sessions() as reader:
        assert await reader.get(IngestReceiptORM, event.event_id) is None

    redis.eval.side_effect = None
    redis.eval.return_value = ["ok", "1-0"]
    await processor(data)
    await processor(data)
    # ClickHouse can contain a raw duplicate after rollback. A committed replay has no side effects.
    assert clickhouse.execute.call_count == redis.eval.await_count == 2
    async with evidence_sessions() as reader:
        assert await reader.get(IngestReceiptORM, event.event_id) is not None
