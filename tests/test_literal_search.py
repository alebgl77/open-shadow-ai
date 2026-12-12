"""Catalog and discovery searches treat user text as a literal substring."""

import csv
from datetime import UTC, datetime

import pytest
from sqlalchemy import JSON, select
from sqlalchemy.dialects.postgresql import ARRAY
from test_evidence_privacy import evidence_sessions as evidence_sessions
from test_extension_inventory_api import inventory_console as inventory_console

from shadai.models.audit import AuditLogORM
from shadai.models.catalog import CatalogItemORM
from shadai.models.detection import DetectionORM


@pytest.mark.parametrize("separator", ["%", "_", "/", "\\", "/_%"])
async def test_literal_search_matches_names_ids_and_audited_exports(inventory_console, monkeypatch, separator):
    sessions = inventory_console.sessions
    table = CatalogItemORM.__table__
    for column in table.columns:
        if isinstance(column.type, ARRAY):
            monkeypatch.setattr(column, "type", column.type.with_variant(JSON(), "sqlite"))
    async with sessions.kw["bind"].begin() as connection:
        await connection.run_sync(table.create)

    now = datetime.now(UTC)
    value = f"Prefix-Foo{separator}Bar-Suffix"
    params = {"search": f"foo{separator}bar"}
    async with sessions.begin() as session:
        for key, name in (("hit", value), ("decoy", "FooXBar"), ("plain", "FooBar")):
            session.add(CatalogItemORM(catalog_item_id=key, canonical_name=name, category="chat"))
        for key, name in ((value, "By ID"), ("named", value), ("FooXBar", "FooBar"), ("plain", "FooXBar")):
            session.add(DetectionORM(
                catalog_item_id=key, entity_name=name, entity_type="saas_app", first_seen_at=now, last_seen_at=now,
            ))

    client = inventory_console.client
    catalog = await client.get("/api/v1/catalog", params=params)
    assert catalog.status_code == 200 and catalog.headers["x-total-count"] == "1"
    assert [row["catalog_item_id"] for row in catalog.json()] == ["hit"]

    listing = await client.get("/api/v1/detections", params=params)
    assert listing.status_code == 200 and listing.json()["total"] == 2
    expected = {"By ID", value}
    assert {row["entity_name"] for row in listing.json()["items"]} == expected
    for fmt in ("csv", "json"):
        export = await client.post("/api/v1/exports/detections", params={**params, "format": fmt})
        assert export.status_code == 200
        rows = csv.DictReader(export.text.splitlines()[1:]) if fmt == "csv" else export.json()["detections"]
        assert {row["entity_name"] for row in rows} == expected

    async with sessions() as session:
        audits = (await session.scalars(select(AuditLogORM).where(AuditLogORM.action == "export_detections"))).all()
        assert len(audits) == 2
        assert all(row.details["filters"] == params and row.details["count"] == 2 for row in audits)
