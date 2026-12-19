"""Bounded, tenant-scoped evidence relationships across all collected source kinds."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_serializer, model_validator

from shadai.config import get_config
from shadai.database import get_clickhouse
from shadai.models.user import UserORM
from shadai.security.rbac import require_role

logger = structlog.get_logger()
router = APIRouter(prefix="/api/v1/evidence", tags=["evidence"])

SourceType = Literal["dns", "proxy", "endpoint", "browser", "oauth", "directory", "instrumented", "casb", "network"]
EvidenceType = Literal["inventory", "observation", "usage"]
Provenance = Literal["unknown", "reported", "instrumented"]
TextFilter = Annotated[str | None, Query(max_length=2048)]
RELATION_FIELDS = (
    "collector_id", "site_id", "service_name", "source_type", "evidence_type", "catalog_match_id",
    "provider", "model", "model_provenance", "measurement_provenance",
)
MEASUREMENT_FIELDS = ("input_tokens", "output_tokens", "cost_usd")
MAX_SAFE_JSON_INTEGER = 2**53 - 1
SerializedTokens = (
    Annotated[int, Field(ge=0, le=MAX_SAFE_JSON_INTEGER)]
    | Annotated[str, Field(pattern=r"^(?:0|[1-9][0-9]*)$", max_length=39)]
    | None
)
EVENT_FIELDS = ("event_id", "timestamp", *RELATION_FIELDS, *MEASUREMENT_FIELDS,
                "domain", "parser_version", "match_field", "match_confidence")
QUERY_SETTINGS = {
    "max_execution_time": 10,
    "max_memory_usage": 512 * 1024 * 1024,
    "max_rows_to_read": 5_000_000,
    "max_result_bytes": 16 * 1024 * 1024,
    "read_overflow_mode": "throw",
    "timeout_overflow_mode": "throw",
    "result_overflow_mode": "throw",
}
LIMITATIONS = [
    "Counts describe retained collected events, not all organizational AI requests or people.",
    "Inventory records presence; observations record a signal; usage is a source-declared claim.",
    "Collector, site and service labels are reported scopes, without inferred device or employee joins.",
    "Provider, model, token and USD cost fields are source-declared, not independently verified billing.",
    "Retries of the same event UUID count once; separately instrumented layers can describe the same call.",
    "Retention and collection gaps limit available evidence. An empty result does not establish AI absence.",
    "Relations are a count-ordered bounded subset; full-window totals precede the relation limit.",
]


class EvidenceScope(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, str_max_length=2048)

    collector_id: str
    site_id: str
    service_name: str
    source_type: SourceType
    evidence_type: EvidenceType
    catalog_match_id: str
    provider: str
    model: str
    model_provenance: Provenance
    measurement_provenance: Provenance


class Measurements(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    input_tokens: int | None = Field(default=None, ge=0, strict=True)
    output_tokens: int | None = Field(default=None, ge=0, strict=True)
    cost_usd: float | None = Field(default=None, ge=0)

    @field_serializer("input_tokens", "output_tokens", when_used="json")
    def exact_token_json(self, value: int | None) -> SerializedTokens:
        """Keep large UInt128 sums and Int64 event values exact in browser JSON."""
        return str(value) if value is not None and value > MAX_SAFE_JSON_INTEGER else value


class EvidenceRelation(EvidenceScope, Measurements):
    observations: int = Field(ge=1, strict=True)
    first_seen: datetime
    last_seen: datetime
    tokens_reported_events: int = Field(ge=0, strict=True)
    input_tokens_reported_events: int = Field(ge=0, strict=True)
    output_tokens_reported_events: int = Field(ge=0, strict=True)
    cost_reported_events: int = Field(ge=0, strict=True)

    @model_validator(mode="after")
    def consistent_measurements(self):
        eligible = self.evidence_type == "usage" and self.measurement_provenance != "unknown"
        if self.tokens_reported_events > self.observations or self.cost_reported_events > self.observations:
            raise ValueError("Invalid measurement coverage")
        if not (
            self.input_tokens_reported_events <= self.tokens_reported_events
            and self.output_tokens_reported_events <= self.tokens_reported_events
            and self.tokens_reported_events <= self.input_tokens_reported_events + self.output_tokens_reported_events
        ):
            raise ValueError("Invalid token coverage")
        if (self.input_tokens is not None) != (self.input_tokens_reported_events > 0) or (
            self.output_tokens is not None
        ) != (self.output_tokens_reported_events > 0):
            raise ValueError("Invalid token availability")
        token_value = self.input_tokens is not None or self.output_tokens is not None
        if token_value != (self.tokens_reported_events > 0) or (self.cost_usd is not None) != (
            self.cost_reported_events > 0
        ):
            raise ValueError("Invalid measurement availability")
        if not eligible and (token_value or self.cost_usd is not None):
            raise ValueError("Measurements require source-declared usage")
        return self


class SourceBreakdown(BaseModel):
    source_type: SourceType
    evidence_type: EvidenceType
    events: int = Field(ge=1, strict=True)


class EvidenceRelations(BaseModel):
    hours: int
    window_start: datetime
    window_end: datetime
    items: list[EvidenceRelation] = Field(max_length=500)
    total_relations: int = Field(ge=0, strict=True)
    total_events: int = Field(ge=0, strict=True)
    represented_relations: int = Field(ge=0, strict=True)
    represented_events: int = Field(ge=0, strict=True)
    truncated: bool
    by_source: list[SourceBreakdown] = Field(max_length=27)
    limitations: list[str]


class EvidenceEvent(EvidenceScope, Measurements):
    event_id: UUID
    timestamp: datetime
    domain: str
    parser_version: str
    match_field: str
    match_confidence: float | None = Field(default=None, ge=0, le=1)


class EvidenceEvents(BaseModel):
    hours: int
    window_start: datetime
    window_end: datetime
    items: list[EvidenceEvent] = Field(max_length=100)
    total: int = Field(ge=0, strict=True)
    page: int
    page_size: int


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _now() -> datetime:
    return datetime.now(UTC)


def _window(hours: int, end: datetime | None) -> tuple[datetime, datetime, dict]:
    now = _now()
    if end is not None and (end.tzinfo is None or end.utcoffset() is None):
        raise HTTPException(status_code=422, detail="Evidence window end requires a timezone")
    try:
        anchor = now if end is None else end.astimezone(UTC)
    except (OverflowError, ValueError):
        raise HTTPException(status_code=422, detail="Evidence window end is outside retained time") from None
    if anchor > now or anchor < now - timedelta(days=get_config().retention.events_days):
        raise HTTPException(status_code=422, detail="Evidence window end is outside retained time")
    start = anchor - timedelta(hours=hours)
    return start, anchor, {
        "tenant": get_config().tenant_id,
        "start": start.strftime("%Y-%m-%d %H:%M:%S.%f"),
        "end": anchor.strftime("%Y-%m-%d %H:%M:%S.%f"),
    }


def _base(params: dict, filters: dict, search: str | None = None) -> str:
    # Apply exact relation filters after UUID deduplication: an older retry must
    # never re-enter a group after the latest retained version changed its metadata.
    columns = ", ".join(EVENT_FIELDS)
    base = f"""SELECT {columns} FROM events
        WHERE tenant_id = %(tenant)s
          AND timestamp >= toDateTime64(%(start)s, 6, 'UTC')
          AND timestamp <= toDateTime64(%(end)s, 6, 'UTC')
        ORDER BY normalized_at DESC LIMIT 1 BY event_id"""
    predicates = []
    for field in RELATION_FIELDS:
        value = filters.get(field)
        if value is not None:
            params[field] = value
            predicates.append(f"{field} = %({field})s")
    if search:
        params["search"] = search
        fields = ("collector_id", "site_id", "service_name", "catalog_match_id", "provider", "model")
        predicates.append("(" + " OR ".join(
            f"positionCaseInsensitiveUTF8({field}, %(search)s) > 0" for field in fields
        ) + ")")
    return f"SELECT {columns} FROM ({base}) WHERE {' AND '.join(predicates)}" if predicates else base


def _unavailable(exc: Exception) -> HTTPException:
    logger.warning("evidence_store_unavailable", error_type=type(exc).__name__)
    return HTTPException(status_code=503, detail="Evidence is temporarily unavailable")


async def _query(sql: str, params: dict):
    try:
        return await asyncio.to_thread(get_clickhouse().execute, sql, params, settings=QUERY_SETTINGS)
    except Exception as exc:
        raise _unavailable(exc) from None


def _decode[T](build: Callable[[], T]) -> T:
    try:
        return build()
    except Exception as exc:
        raise _unavailable(exc) from None


def _check_time(value: datetime, start: datetime, end: datetime) -> datetime:
    value = _utc(value)
    if not start <= value <= end:
        raise ValueError("Stored timestamp outside evidence window")
    return value


def _check_scope(item: EvidenceScope, params: dict) -> None:
    if any(field in params and getattr(item, field) != params[field] for field in RELATION_FIELDS):
        raise ValueError("Stored event outside exact relation scope")


@router.get("/relations", response_model=EvidenceRelations)
async def get_evidence_relations(
    hours: int = Query(24, ge=1, le=168),
    limit: int = Query(300, ge=1, le=500),
    source_type: SourceType | None = None,
    evidence_type: EvidenceType | None = None,
    search: Annotated[str | None, Query(max_length=128)] = None,
    end: datetime | None = None,
    _user: UserORM = Depends(require_role("analyst")),
):
    """One snapshot of exact relationships and complete, deduplicated source counts."""
    start, anchor, params = _window(hours, end)
    base = _base(params, {"source_type": source_type, "evidence_type": evidence_type}, search)
    fields = ", ".join(RELATION_FIELDS)
    eligible = "evidence_type = 'usage' AND measurement_provenance != 'unknown'"
    rows = await _query(
        f"""WITH sumMappedArrays([(toString(source_type), toString(evidence_type))], [observations]) AS sources
        SELECT count(), sum(observations), arrayZip(sources.1, sources.2),
          arraySlice(arrayPartialSort(x -> (-toInt64(x.2), -toUnixTimestamp64Micro(x.4), x.1),
            %(limit)s, groupArray((({fields}), observations, first_seen, last_seen,
              sum_input, sum_output, sum_cost, tokens_reported_events, cost_reported_events,
              input_tokens_reported_events, output_tokens_reported_events))), 1, %(limit)s)
        FROM (
          SELECT {fields}, count() AS observations, min(timestamp) AS first_seen, max(timestamp) AS last_seen,
            sumOrNullIf(toUInt128(input_tokens), {eligible}) AS sum_input,
            sumOrNullIf(toUInt128(output_tokens), {eligible}) AS sum_output,
            sumOrNullIf(cost_usd, {eligible}) AS sum_cost,
            countIf(({eligible}) AND (input_tokens IS NOT NULL OR output_tokens IS NOT NULL))
              AS tokens_reported_events,
            countIf(({eligible}) AND cost_usd IS NOT NULL) AS cost_reported_events,
            countIf(({eligible}) AND input_tokens IS NOT NULL) AS input_tokens_reported_events,
            countIf(({eligible}) AND output_tokens IS NOT NULL) AS output_tokens_reported_events
          FROM ({base}) GROUP BY {fields}
        )""",
        {**params, "limit": limit},
    )

    def build() -> EvidenceRelations:
        [(total_relations, total_events, source_rows, relations)] = rows
        by_source = [SourceBreakdown(source_type=key[0], evidence_type=key[1], events=count)
                     for key, count in source_rows]
        if sum(item.events for item in by_source) != total_events or len({
            (item.source_type, item.evidence_type) for item in by_source
        }) != len(by_source):
            raise ValueError("Invalid source totals")
        items = []
        keys = set()
        for relation in relations:
            (key, count, first, last, input_tokens, output_tokens, cost,
             tokens_count, costs_count, inputs, outputs) = relation
            if tuple(key) in keys:
                raise ValueError("Duplicate relation")
            keys.add(tuple(key))
            first, last = _check_time(first, start, anchor), _check_time(last, start, anchor)
            if first > last:
                raise ValueError("Invalid relation ordering")
            item = EvidenceRelation(
                **dict(zip(RELATION_FIELDS, key, strict=True)), observations=count, first_seen=first, last_seen=last,
                input_tokens=input_tokens, output_tokens=output_tokens, cost_usd=cost,
                tokens_reported_events=tokens_count, cost_reported_events=costs_count,
                input_tokens_reported_events=inputs, output_tokens_reported_events=outputs,
            )
            _check_scope(item, params)
            items.append(item)
        represented = sum(item.observations for item in items)
        if len(items) > limit or len(items) > total_relations or represented > total_events:
            raise ValueError("Invalid represented totals")
        if total_relations > total_events or (len(items) == total_relations and represented != total_events):
            raise ValueError("Invalid complete totals")
        return EvidenceRelations(
            hours=hours, window_start=start, window_end=anchor, items=items,
            total_relations=total_relations, total_events=total_events,
            represented_relations=len(items), represented_events=represented, truncated=len(items) < total_relations,
            by_source=sorted(by_source, key=lambda row: (row.source_type, row.evidence_type)), limitations=LIMITATIONS,
        )

    return _decode(build)


@router.get("/events", response_model=EvidenceEvents)
async def get_evidence_events(
    hours: int = Query(24, ge=1, le=168),
    end: datetime | None = None,
    source_type: SourceType | None = None,
    evidence_type: EvidenceType | None = None,
    model_provenance: Provenance | None = None,
    measurement_provenance: Provenance | None = None,
    collector_id: TextFilter = None,
    site_id: TextFilter = None,
    service_name: TextFilter = None,
    catalog_match_id: TextFilter = None,
    provider: TextFilter = None,
    model: TextFilter = None,
    page: int = Query(1, ge=1, le=100_000),
    page_size: int = Query(20, ge=1, le=100),
    _user: UserORM = Depends(require_role("analyst")),
):
    """Paginated metadata for the exact relation tuple, in an anchored retained window."""
    start, anchor, params = _window(hours, end)
    base = _base(params, {
        "source_type": source_type, "evidence_type": evidence_type, "collector_id": collector_id,
        "site_id": site_id, "service_name": service_name, "catalog_match_id": catalog_match_id,
        "provider": provider, "model": model, "model_provenance": model_provenance,
        "measurement_provenance": measurement_provenance,
    })
    # Aggregate and page share one query snapshot, including an empty out-of-range
    # page. The collected page array has at most page_size rows before aggregation.
    page_rows = f"""SELECT {', '.join(EVENT_FIELDS)} FROM ({base})
        ORDER BY timestamp DESC, event_id DESC LIMIT %(limit)s OFFSET %(offset)s"""
    rows = await _query(
        f"SELECT (SELECT count() FROM ({base})), groupArray(({', '.join(EVENT_FIELDS)})) FROM ({page_rows})",
        {**params, "limit": page_size, "offset": (page - 1) * page_size},
    )

    def build() -> EvidenceEvents:
        [(total, event_rows)] = rows
        items = []
        for row in event_rows:
            item = EvidenceEvent(**dict(zip(EVENT_FIELDS, row, strict=True)))
            item.timestamp = _check_time(item.timestamp, start, anchor)
            _check_scope(item, params)
            eligible = item.evidence_type == "usage" and item.measurement_provenance != "unknown"
            if not eligible:
                item.input_tokens = item.output_tokens = item.cost_usd = None
            if not item.catalog_match_id:
                item.match_field = ""
                item.match_confidence = None
            items.append(item)
        if len(items) > page_size or len({item.event_id for item in items}) != len(items):
            raise ValueError("Invalid event page")
        expected = min(page_size, max(0, total - (page - 1) * page_size))
        if len(items) != expected:
            raise ValueError("Invalid event count")
        items.sort(key=lambda item: (item.timestamp, item.event_id), reverse=True)
        return EvidenceEvents(
            hours=hours, window_start=start, window_end=anchor, items=items, total=total,
            page=page, page_size=page_size,
        )

    return _decode(build)
