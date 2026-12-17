"""Rows for the row-level security tests, and the catalog discovery they are driven by.

The superuser inserts the rows; it bypasses row-level security, so it also sees every
row, which makes it the reference count. Each table the app role can read needs a
factory: the tests discover the readable tables from pg_catalog and fail on a table
without one, so a new table cannot arrive without its fail-closed test. Advisor-scoped
tables have one in FACTORIES; product_sheets, the one global table (ADR 0010), has
SHEET and its own tests.

Every id starts with SEED and names its advisor, and the seed's advisor rows carry
SEED_ADVISOR, so the seed never collides with other data and the cleanup removes
exactly the seed. The rows are committed: the database tests assume one pytest process
at a time (no xdist). Advisor ids come from branding.

The corpus may be loaded (`make load`, or tests/db/test_loader.py earlier in the run),
and the seed lives beside it: where an advisor row exists, the seed adds its rows under
it and leaves the row alone. The loader replaces an advisor's rows, the seed's included,
so each test module seeds for itself (the `seeded` fixture is module-scoped).
"""

from __future__ import annotations

import datetime
import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from dbtools import SUPERUSER_URL, Connection
from psycopg import sql

from app.config import branding
from app.config.embedding import DIM
from app.db import names
from app.db.connect import connect

SEED = "rls-seed"
# The seed's advisor rows say so, so a run that was killed before its cleanup is
# cleaned up by the next one (review finding test-12). Real rows never carry it.
SEED_ADVISOR = "Seed advisor"
# The advisors whose rows the tests compare: the demo mandate's advisor, and another.
MINE = next(person for person in branding.ADVISORS if person.id == branding.DEMO_MANDATE.advisor_id)
OTHER = next(person for person in branding.ADVISORS if person is not MINE)

# Relations in a schema that is not a system schema, readable by the connected role.
READABLE = (
    "SELECT n.nspname, c.relname, c.relkind, c.relrowsecurity, c.relforcerowsecurity,"
    " coalesce(c.reloptions, '{}')"
    " FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
    " WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'"
    " AND c.relkind IN ('r', 'p', 'v', 'm', 'f')"
    " AND has_any_column_privilege(c.oid, 'SELECT')"
    " ORDER BY 1, 2"
)


def readable(conn: Connection) -> list[tuple[Any, ...]]:
    return conn.execute(READABLE).fetchall()


def discovered_tables(conn: Connection) -> list[str]:
    """The readable relations as schema.name, as the connected role sees them."""
    return [f"{schema}.{name}" for schema, name, *_ in readable(conn)]


def vector(seed: int) -> str:
    """A DIM-dimensional vector literal."""
    values = [0.0] * DIM
    values[seed % DIM] = 1.0
    return "[" + ",".join(str(value) for value in values) + "]"


def rows_for(advisor_id: str, suffix: str, parent: str = "1") -> dict[str, dict[str, Any]]:
    """One row per table for advisor_id, parents first; children point at the parent
    rows with suffix `parent`, which the seed creates. A draft and a follow-up point at
    the proposal of their own suffix (M1 PR 14): one row each per proposal, by key."""
    key = f"{SEED}-{advisor_id}"
    call = "{}"
    return {
        "advisors": {"advisor_id": advisor_id, "display_name": f"{SEED_ADVISOR} {advisor_id}"},
        "mandates": {"advisor_id": advisor_id, "id": f"{key}-{suffix}-m", "family": "Seedfamily"},
        "mandate_contacts": {
            "advisor_id": advisor_id,
            "mandate_id": f"{key}-{parent}-m",
            "email": f"{key}-{suffix}@{branding.DOMAINS.staff}",
        },
        "documents": {
            "advisor_id": advisor_id,
            "id": f"{key}-{suffix}-d",
            "mandate_id": f"{key}-{parent}-m",
            "title": "Seed report",
            "body": "Quarterly portfolio report, seeded for the boundary tests.",
            "lang": "english",
            "origin": "portfolio_system",
        },
        "chunks": {
            "advisor_id": advisor_id,
            "id": f"{key}-{suffix}-c",
            "document_id": f"{key}-{parent}-d",
            "ordinal": 0,
            "body": "Quarterly portfolio report.",
            "embedding": vector(0),
            "embedding_model": "fake/seed",
            "embedding_revision": "seed",
        },
        # The approval gate's tables (M1 PR 14, ADR 0011): a pending proposal, and the
        # draft and follow-up a redeem would write for it.
        "proposals": {
            "advisor_id": advisor_id,
            "id": f"{key}-{suffix}-p",
            "mandate_id": f"{key}-{parent}-m",
            "tool": "create_followup",
            "call": call,
            "call_sha256": hashlib.sha256(call.encode()).hexdigest(),
        },
        "drafts": {
            "advisor_id": advisor_id,
            "id": f"{key}-{suffix}-dr",
            "proposal_id": f"{key}-{suffix}-p",
            "mandate_id": f"{key}-{parent}-m",
            "recipients": [f"{key}-{suffix}@{branding.DOMAINS.staff}"],
            "subject": "Seed draft",
            "body": "A draft, seeded for the boundary tests.",
            "origin": "agent_draft",
        },
        "followups": {
            "advisor_id": advisor_id,
            "id": f"{key}-{suffix}-f",
            "proposal_id": f"{key}-{suffix}-p",
            "mandate_id": f"{key}-{parent}-m",
            "title": "Seed follow-up",
            "due": datetime.date(2026, 12, 1),
            "notes": "",
            "origin": "agent_followup",
        },
    }


# The advisor-scoped tables a factory exists for, in insert order.
FACTORIES = tuple(rows_for("x", "1"))
ADVISOR_TABLES = frozenset(f"{names.SCHEMA}.{table}" for table in FACTORIES)
# The one global table (ADR 0010): no advisor_id, read in any advisor transaction. The
# catalog tests exempt this name, and only this name, from the advisor_id rules.
SHEETS = f"{names.SCHEMA}.product_sheets"
GLOBAL_TABLES = frozenset({SHEETS})
TABLES = ADVISOR_TABLES | GLOBAL_TABLES

# One seeded product sheet.
SHEET = {
    "id": f"{SEED}-sheet",
    "title": "Seed sheet",
    "body": "A product sheet, seeded for the boundary tests.",
    "lang": "english",
    "url": f"https://{branding.DOMAINS.staff}/products/{SEED}-sheet",
    "origin": "product_catalogue",
    "embedding": vector(1),
    "embedding_model": "fake/seed",
    "embedding_revision": "seed",
}
# The column that marks a seeded row, where it is not id. The approval gate's rows go by
# their mandate (M1 PR 14): the gate draws random ids, and tests/db/test_approval.py
# proposes under the seed's mandates, so the cleanup removes those rows too.
SEED_COLUMN = {
    "mandate_contacts": "mandate_id",
    "proposals": "mandate_id",
    "drafts": "mandate_id",
    "followups": "mandate_id",
}


def table_id(table: str) -> sql.Identifier:
    return sql.Identifier(names.SCHEMA, table.rpartition(".")[2])


def insert_statement(table: str, row: dict[str, Any], *, if_absent: bool = False) -> sql.Composed:
    statement = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
        table_id(table),
        sql.SQL(", ").join(sql.Identifier(column) for column in row),
        sql.SQL(", ").join(sql.Placeholder(column) for column in row),
    )
    if if_absent:
        statement += sql.SQL(" ON CONFLICT DO NOTHING")
    return statement


def insert(conn: Connection, table: str, row: dict[str, Any], *, if_absent: bool = False) -> int:
    return conn.execute(insert_statement(table, row, if_absent=if_absent), row).rowcount


def key_of(table: str, row: dict[str, Any]) -> tuple[str, Any]:
    """The column besides advisor_id that tells one advisor's rows apart, and its value."""
    name = table.rpartition(".")[2]
    column = {"advisors": "advisor_id", "mandate_contacts": "email"}.get(name, "id")
    return column, row[column]


def cleanup(conn: Connection) -> None:
    """Delete every seeded row, children first.

    Also every row that hangs off a seed advisor row, whatever its id (review finding
    test-5): a run killed before its teardown can leave rows a test planted under a real
    id, such as the demo mandate, and the seed advisor could not be deleted past them.
    A real advisor's rows are never touched: their advisor row is not the seed's.
    """
    seed_advisors = sql.SQL("SELECT advisor_id FROM {} WHERE display_name LIKE %s").format(
        table_id("advisors")
    )
    for table in reversed(FACTORIES):
        if table != "advisors":
            conn.execute(
                sql.SQL("DELETE FROM {} WHERE advisor_id IN ({})").format(
                    table_id(table), seed_advisors
                ),
                (SEED_ADVISOR + " %",),
            )
    for table in reversed(FACTORIES):
        if table == "advisors":
            conn.execute(
                sql.SQL("DELETE FROM {} WHERE display_name LIKE %s").format(table_id(table)),
                (SEED_ADVISOR + " %",),
            )
        else:
            conn.execute(
                sql.SQL("DELETE FROM {} WHERE {} LIKE %s").format(
                    table_id(table), sql.Identifier(SEED_COLUMN.get(table, "id"))
                ),
                (SEED + "-%",),
            )
    conn.execute(
        sql.SQL("DELETE FROM {} WHERE id LIKE %s").format(table_id(SHEETS)), (SEED + "-%",)
    )


@contextmanager
def seeded_database() -> Iterator[None]:
    """One row per advisor-scoped table for each advisor, and one product sheet,
    committed; removed again afterwards."""
    with connect(SUPERUSER_URL, autocommit=True) as conn:
        cleanup(conn)
        with conn.transaction():
            for person in branding.ADVISORS:
                for table, row in rows_for(person.id, "1").items():
                    insert(conn, f"{names.SCHEMA}.{table}", row, if_absent=True)
            insert(conn, SHEETS, SHEET, if_absent=True)
        try:
            yield
        finally:
            cleanup(conn)


def count(conn: Connection, table: str, advisor_id: str | None = None) -> int:
    query = sql.SQL("SELECT count(*) FROM {}").format(table_id(table))
    if advisor_id is None:
        return conn.execute(query).fetchone()[0]
    query += sql.SQL(" WHERE advisor_id = %s")
    return conn.execute(query, (advisor_id,)).fetchone()[0]
