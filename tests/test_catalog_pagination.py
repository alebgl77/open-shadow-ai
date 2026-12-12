"""Catalog pagination preserves every matching item across a display-name tie."""

from fastapi import Response
from sqlalchemy import JSON
from sqlalchemy.dialects.postgresql import ARRAY

from shadai.api.catalog import list_catalog
from shadai.models.catalog import CatalogItemORM


async def test_catalog_tie_across_page_limit(identity_sessions, monkeypatch):
    table = CatalogItemORM.__table__
    for column in table.columns:
        if isinstance(column.type, ARRAY):
            monkeypatch.setattr(column, "type", column.type.with_variant(JSON(), "sqlite"))
    async with identity_sessions.kw["bind"].begin() as connection:
        await connection.run_sync(table.create)

    def item(key, name="Tool Z", category="chat", status="active"):
        return CatalogItemORM(catalog_item_id=key, canonical_name=name, category=category, status=status)

    async with identity_sessions.begin() as session:
        session.add_all(item(f"z-{i:02}", f"Tool {i:02}") for i in range(99))
        session.add_all([item("b"), item("a")])
        session.add_all([item("miss", "Chat"), item("off", status="disabled"), item("other", category="api")])

    async with identity_sessions() as session:
        for page, expected in [(1, [f"z-{i:02}" for i in range(99)] + ["a"]), (2, ["b"]), (3, [])]:
            response = Response()
            rows = await list_catalog(
                response, search="tool", category="chat", page=page, page_size=100, session=session
            )
            assert response.headers["X-Total-Count"] == "101"
            assert [row.catalog_item_id for row in rows] == expected

        response = Response()
        rows = await list_catalog(
            response, ids=["b", "b", "off", "missing", "z-01"], page=1, page_size=20, session=session
        )
        assert [row.catalog_item_id for row in rows] == ["z-01", "b"]
        assert response.headers["X-Total-Count"] == "2"
