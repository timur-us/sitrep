"""Each reason a request's GuardError can name, planted on its real path (M1 PR 17a-1).

For tests/db/test_ask.py (the span) and tests/db/test_recorder.py (the recording). Only a
statement or the pool is planted; the raise is the app's own, so each reason comes from
the code that names it:

- `foreign_row`, in a READ handler: the mandate lookup reads another advisor's id for
  the demo mandate, so handlers._own() refuses inside the loop, after one model call;
- `foreign_row`, in the citations' lookup: the cited documents read another advisor's
  id, so the route's lookup after the loop refuses, after two model calls;
- `unknown_trust`, in the citations' lookup: a trust the schema cannot hold;
- `not_idle`, in the route's check before the first model call: the real
  advisor_transaction() is handed a connection already inside a transaction. The pool's
  own check() would close such a connection first (`pool_check`, which a request never
  sees: psycopg_pool takes another and ends in PoolTimeout), so a stand-in pool hands it
  over unchecked.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import pytest
from psycopg import sql

from app.api import ask
from app.auth.identity import VerifiedAdvisor
from app.config import branding
from app.db import queries, session
from app.db.connect import connect

DEMO = branding.DEMO_MANDATE
OTHER = next(person.id for person in branding.ADVISORS if person.id != DEMO.advisor_id)


@dataclass(frozen=True)
class Break:
    """What a planted path gives: the reason, how many model calls ran before it, and
    what the scripted search must add to reach it."""

    reason: str
    model_calls: int
    arguments: Mapping[str, Any] = field(default_factory=dict)


class OneConnection:
    """A pool stand-in that hands out one connection, with no check."""

    def __init__(self, conn: Any) -> None:
        self.conn = conn

    @contextmanager
    def connection(self) -> Iterator[Any]:
        yield self.conn


def _handler_foreign_row(monkeypatch: pytest.MonkeyPatch, url: str) -> Break:
    statement = sql.SQL("SELECT {}::text, m.id FROM mandates m WHERE m.id = %s").format(
        sql.Literal(OTHER)
    )
    monkeypatch.setattr(queries, "MANDATE_VISIBLE", statement)
    return Break("foreign_row", model_calls=1, arguments={"mandate_id": DEMO.id})


def _citations_foreign_row(monkeypatch: pytest.MonkeyPatch, url: str) -> Break:
    statement = sql.SQL(
        "SELECT {}::text, d.id, d.title, d.trust FROM documents d WHERE d.id = ANY(%s)"
    ).format(sql.Literal(OTHER))
    monkeypatch.setattr(queries, "CITED_DOCUMENTS", statement)
    return Break("foreign_row", model_calls=2)


def _citations_unknown_trust(monkeypatch: pytest.MonkeyPatch, url: str) -> Break:
    statement = (
        "SELECT d.advisor_id, d.id, d.title, 'trusted' FROM documents d WHERE d.id = ANY(%s)"
    )
    monkeypatch.setattr(queries, "CITED_DOCUMENTS", statement)
    return Break("unknown_trust", model_calls=2)


def _check_not_idle(monkeypatch: pytest.MonkeyPatch, url: str) -> Break:
    @contextmanager
    def inside_a_transaction(pool: object, advisor: VerifiedAdvisor) -> Iterator[Any]:
        with connect(url, autocommit=True) as conn:
            conn.execute("BEGIN")
            try:
                with session.advisor_transaction(OneConnection(conn), advisor) as handle:  # type: ignore[arg-type]
                    yield handle
            finally:
                conn.execute("ROLLBACK")

    monkeypatch.setattr(ask, "advisor_transaction", inside_a_transaction)
    return Break("not_idle", model_calls=0)


PATHS = {
    "handler-foreign-row": _handler_foreign_row,
    "citations-foreign-row": _citations_foreign_row,
    "citations-unknown-trust": _citations_unknown_trust,
    "check-not-idle": _check_not_idle,
}


def plant(name: str, monkeypatch: pytest.MonkeyPatch, database_url: str) -> Break:
    """Plant the path called name for the rest of the test (monkeypatch undoes it)."""
    return PATHS[name](monkeypatch, database_url)
