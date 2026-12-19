"""At-least-once ingestion. PostgreSQL receipts suppress completed retries.

A crash between ClickHouse persistence and receipt commit can leave duplicate raw
rows. Analytics deduplicate event_id; correlation has a separate atomic ledger.
"""

import asyncio
import os
import time
from contextlib import suppress
from datetime import UTC, datetime

import redis.asyncio as aioredis
import structlog
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from shadai.api.ingestion import SOURCE_TYPES
from shadai.config import CatalogSettings, get_config, load_config, validate_security
from shadai.database import init_clickhouse
from shadai.engine.catalog_loader import load_database_catalog
from shadai.engine.declared_applications import configured_catalog_matcher
from shadai.engine.extension_inventory import record_inventory
from shadai.engine.matcher import AMBIGUOUS_MATCH_FIELD
from shadai.models.receipts import IngestReceiptORM
from shadai.utils.queue_admission import admit_records
from shadai.utils.queueing import prepare_queued_event, queue_fields
from shadai.workers.probe import ProcessProbe
from shadai.workers.streams import StreamConsumer

logger = structlog.get_logger()
GROUP_NAME = "ingest_group"
STREAMS = [f"events:{source}" for source in SOURCE_TYPES]


async def load_ready_matcher(session, *, settings: CatalogSettings | None = None):
    index = await load_database_catalog(session)
    if not index.items:
        raise RuntimeError("No active catalog entries; sync/enable the catalog before starting ingestion")
    return configured_catalog_matcher(index, settings if settings is not None else get_config().catalog)


class EventProcessor:
    def __init__(self, redis, clickhouse, session_factory, matcher, *, settings=None):
        self.redis, self.clickhouse = redis, clickhouse
        self.session_factory, self.matcher = session_factory, matcher
        self.settings = settings

    async def __call__(self, data):
        # Streams carry only events prepared at an ingestion boundary, where untrusted match
        # fields were cleared and paths or user agents were evaluated before being discarded.
        event = prepare_queued_event(data)
        async with self.session_factory() as session:
            async with session.begin():
                await session.execute(
                    text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                    {"key": "event:" + str(event.event_id)},
                )
                # Claim the ID in one statement. The claim stays private until all writes succeed.
                claimed = await session.scalar(
                    pg_insert(IngestReceiptORM)
                    .values(event_id=event.event_id)
                    .on_conflict_do_nothing(index_elements=[IngestReceiptORM.event_id])
                    .returning(IngestReceiptORM.event_id)
                )
                if claimed is None:
                    return
                if event.match_field == AMBIGUOUS_MATCH_FIELD:
                    # Discarded URL/UA evidence tied: retained fields must not pick a weaker winner.
                    event.catalog_match_id, event.match_confidence = "", 0
                    match = None
                else:
                    match = self.matcher.upstream_match(event)
                    if match is None:
                        # No boundary match, or one whose catalog entry is no longer active.
                        event.catalog_match_id, event.match_field, event.match_confidence = "", "", 0
                        match = self.matcher.match_event(event)
                if match:
                    event.catalog_match_id = match.catalog_item_id
                    event.match_field = match.matched_field
                    event.match_confidence = match.match_confidence
                values = event.to_clickhouse_dict()
                columns = ", ".join(values)
                await asyncio.to_thread(self.clickhouse.execute, f"INSERT INTO events ({columns}) VALUES", [values])
                # Inventory state commits with the receipt: a ClickHouse or queue failure rolls both back.
                await record_inventory(session, event, match, now=datetime.now(UTC))
                if match:
                    await admit_records(self.redis, [{"stream": "matches", "fields": {
                            **queue_fields(event.model_dump_json(), payload_field="event",
                                           accepted_at=event.timestamp if "accepted_at" not in data else
                                           datetime.fromisoformat(data["accepted_at"])),
                            "catalog_item_id": match.catalog_item_id,
                            "match_field": match.matched_field,
                            "match_confidence": str(match.match_confidence),
                    }}], settings=self.settings)


async def run_ingest_worker(worker_id=None):
    config = load_config()
    validate_security(config)
    redis = aioredis.from_url(config.database.redis_url, decode_responses=True)
    engine = create_async_engine(config.database.postgres_url, pool_pre_ping=True)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    ch = init_clickhouse(config.database)
    consumer = StreamConsumer(redis, GROUP_NAME, worker_id or f"ingest-{os.getpid()}", STREAMS,
                              operational=True, settings=config.redis_queue)
    heartbeat = None
    try:
        async with ProcessProbe('ingest') as probe:
            consumer.probe = probe
            await consumer.initialize()
            heartbeat = asyncio.create_task(consumer.operations.heartbeat())
            async with sessions() as session:
                matcher = await load_ready_matcher(session, settings=config.catalog)
            processor = EventProcessor(redis, ch, sessions, matcher, settings=config.redis_queue)
            probe.mark_initialized()
            last_reload = time.monotonic()
            while True:
                try:
                    if time.monotonic() - last_reload >= config.catalog.reload_interval_seconds:
                        async with sessions() as session:
                            processor.matcher = await load_ready_matcher(session, settings=config.catalog)
                        last_reload = time.monotonic()
                    completed = True
                    for stream, messages in await consumer.read():
                        for message_id, data in messages:
                            completed = await consumer.process(stream, message_id, data, processor) and completed
                    if completed:
                        probe.successful_cycle()
                except Exception as exc:
                    logger.error("ingest_loop_failed", error_type=type(exc).__name__)
                    async with probe.phase('blocked'):
                        await asyncio.sleep(2)
                    probe.set_phase('blocked')
    finally:
        if heartbeat:
            heartbeat.cancel()
            with suppress(asyncio.CancelledError):
                await heartbeat
        ch.disconnect()
        await redis.aclose()
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(run_ingest_worker())
