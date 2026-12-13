"""Dashboard API routes — executive summary, trends, top tools, source health."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import DateTime, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from shadai.api.detections import RISK_THRESHOLDS, filter_detections, order_detections, retained_identity_count
from shadai.api.ingestion import SOURCE_TYPES
from shadai.config import get_config
from shadai.database import get_clickhouse, get_postgres_session
from shadai.models.catalog import CatalogItemORM
from shadai.models.detection import DetectionORM
from shadai.models.user import UserORM
from shadai.security.auth import get_current_user

logger = structlog.get_logger()
router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


@router.get("/summary")
async def get_summary(
    _user: UserORM = Depends(get_current_user),
    session: AsyncSession = Depends(get_postgres_session, scope="function"),
):
    """Compute all counters from the same statement snapshot during concurrent reviews."""
    scoped = filter_detections(
        select(
            func.count().label("total"),
            func.count().filter(DetectionORM.classification == "unsanctioned").label("unsanctioned"),
            func.count().filter(DetectionORM.risk_score >= RISK_THRESHOLDS["high"]).label("high_risk"),
            func.count().filter(DetectionORM.analyst_status == "new").label("unreviewed"),
        ),
        include_false_positives=False,
    )
    return dict((await session.execute(scoped)).mappings().one())


@router.get("/trend")
async def get_trend(
    days: int = Query(30, ge=7, le=90),
    _user: UserORM = Depends(get_current_user),
    session: AsyncSession = Depends(get_postgres_session, scope="function"),
):
    """First observations of active discoveries in a rolling window, grouped by UTC day."""
    end = datetime.now(UTC)
    start = end - timedelta(days=days)
    day = func.date_trunc("day", DetectionORM.first_seen_at, "UTC", type_=DateTime(timezone=True))
    scoped = filter_detections(
        select(day, func.count()).where(DetectionORM.first_seen_at.between(start, end)).group_by(day),
        include_false_positives=False,
    )
    counts = dict((await session.execute(scoped)).all())
    if not counts:
        return []
    # Include the partial days at both ends. Missing dates would compress the chart's time axis.
    midnight = start.replace(hour=0, minute=0, second=0, microsecond=0)
    dates = (midnight + timedelta(days=offset) for offset in range(days + 1))
    return [{"date": date.isoformat(), "count": counts.get(date, 0)} for date in dates]


@router.get("/top-tools")
async def get_top_tools(
    limit: int = Query(10, ge=5, le=50),
    _user: UserORM = Depends(get_current_user),
    session: AsyncSession = Depends(get_postgres_session, scope="function"),
):
    """Top AI tools by event count."""
    scoped = filter_detections(
        select(
            DetectionORM.entity_name,
            DetectionORM.entity_type,
            DetectionORM.classification,
            DetectionORM.total_events_count,
            retained_identity_count("user").label("users_count"),
            DetectionORM.risk_score,
        ),
        include_false_positives=False,
    )
    result = await session.execute(order_detections(scoped, "total_events_count", "desc").limit(limit))
    return [
        {
            "name": row.entity_name,
            "entity_type": row.entity_type,
            "classification": row.classification,
            "events_count": row.total_events_count,
            "users_count": row.users_count,
            "risk_score": row.risk_score,
        }
        for row in result.all()
    ]


@router.get("/source-health")
async def get_source_health(_user: UserORM = Depends(get_current_user)):
    """Observed event freshness; authenticated collector contact is in /collectors.

    This event-only view cannot establish liveness for empty snapshots or a quiet
    collector. The admin registry separates server contact from client event time.
    """
    rows = await asyncio.to_thread(
        get_clickhouse().execute,
        """
        SELECT source_type, max(timestamp), uniqExactIf(event_id, timestamp > now() - INTERVAL 1 HOUR)
        FROM events WHERE tenant_id = %(tenant)s GROUP BY source_type
    """,
        {"tenant": get_config().tenant_id},
    )
    observed = {row[0]: row[1:] for row in rows}
    now = datetime.now(UTC)
    sources = []
    for source in SOURCE_TYPES:
        last_event, count = observed.get(source, (None, 0))
        if last_event and last_event.tzinfo is None:
            last_event = last_event.replace(tzinfo=UTC)
        age = (now - last_event).total_seconds() if last_event else float("inf")
        sources.append(
            {
                "source_type": source,
                "status": "active" if age < 3600 else "warning" if age < 14400 else "inactive",
                "last_event": last_event.isoformat() if last_event else None,
                "events_per_minute": round(count / 60, 1),
                "events_1h": count,
                "window_hours": 1,
            }
        )
    return sources


# One snapshot for every breakdown. LIMIT BY keeps the latest retry of an event.
# Tuple keys preserve the original labels even when a provider or model contains a separator.
# Only the top 100 models leave ClickHouse. Counts and measurements include the entire window.
EVIDENCE_SQL = """
    WITH
        sumMappedArrays([(origin, evidence_kind)], [1]) AS sources,
        sumMappedArrays([catalog_match_id], [1]) AS items,
        sumMappedArraysIf([(provider, model, provenance)], [1], known_model) AS models
    SELECT count(), uniqExactIf(actor, actor != ''), uniqExactIf(device, device != ''),
           countIf(known_model), countIf(input_tokens IS NOT NULL OR output_tokens IS NOT NULL),
           countIf(cost_usd IS NOT NULL), sumOrNull(input_tokens), sumOrNull(output_tokens), sumOrNull(cost_usd),
           arrayZip(sources.1, sources.2), arrayZip(items.1, items.2),
           arraySlice(arrayPartialSort(x -> (-toInt64(x.2), x.1), 100, arrayZip(models.1, models.2)), 1, 100)
    FROM (
        SELECT event_id, if(user_id != '', user_id, username) AS actor,
               if(device_id != '', device_id, hostname) AS device,
               CAST(source_type AS String) AS origin, CAST(evidence_type AS String) AS evidence_kind,
               catalog_match_id, provider, model, CAST(model_provenance AS String) AS provenance,
               model != '' AND model_provenance != 'unknown' AS known_model,
               input_tokens, output_tokens, cost_usd
        FROM events
        WHERE tenant_id = %(tenant)s
          AND timestamp >= toDateTime64(%(start)s, 6, 'UTC')
          AND timestamp <= toDateTime64(%(end)s, 6, 'UTC')
        ORDER BY normalized_at DESC LIMIT 1 BY event_id
    )
"""
# Exact deduplication and model counts grow with cardinality. Never return partial totals on overflow.
EVIDENCE_SETTINGS = {
    "max_execution_time": 10,
    "max_memory_usage": 512 * 1024 * 1024,
    "max_result_bytes": 16 * 1024 * 1024,
    "timeout_overflow_mode": "throw",
    "result_overflow_mode": "throw",
}


@router.get("/evidence")
async def get_evidence(
    days: int = Query(30, ge=1, le=90),
    _user: UserORM = Depends(get_current_user),
    session: AsyncSession = Depends(get_postgres_session, scope="function"),
):
    """Distinct collected evidence, never a proxy for AI calls or prompt inspection."""
    end = datetime.now(UTC)
    start = end - timedelta(days=days)
    # Native datetime parameters lose fractional seconds in clickhouse-driver.
    params = {
        "tenant": get_config().tenant_id,
        "start": start.strftime("%Y-%m-%d %H:%M:%S.%f"),
        "end": end.strftime("%Y-%m-%d %H:%M:%S.%f"),
    }
    try:
        (row,) = await asyncio.to_thread(get_clickhouse().execute, EVIDENCE_SQL, params, settings=EVIDENCE_SETTINGS)
    except Exception as exc:
        logger.warning("dashboard_evidence_unavailable", error_type=type(exc).__name__)
        raise HTTPException(status_code=503, detail="Evidence is temporarily unavailable") from None
    total, users, devices, known, tokens, costs, input_tokens, output_tokens, cost_usd, by_source, items, models = row
    grouped = {}
    if items:
        result = await session.execute(select(CatalogItemORM.catalog_item_id, CatalogItemORM.category))
        categories = dict(result.all())
        for item_id, count in items:
            category = categories.get(item_id, "unmatched")
            grouped[category] = grouped.get(category, 0) + count
    return {
        "window_days": days,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "total_events": total,
        "unique_users": users,
        "unique_devices": devices,
        "by_category": [{"category": category, "events": count} for category, count in sorted(grouped.items())],
        "by_source": [
            {"source_type": source, "evidence_type": kind, "events": count} for (source, kind), count in by_source
        ],
        "models": [
            {"provider": provider, "model": model, "model_provenance": provenance, "events": count}
            for (provider, model, provenance), count in models
        ],
        "measurement": {
            "model_known_events": known,
            "tokens_reported_events": tokens,
            "cost_reported_events": costs,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cost_usd": cost_usd,
        },
    }
