"""Tests refuse a database that holds attack documents (M1 PR 17a-2, item 8 of the plan).

`make redteam-live` loads one red-team case's `rt-` documents into the Compose database,
which the agent clone shares, and its trap puts the plain corpus back (`make load`).
Should one survive, or arrive while a session runs, a test would read attack text. So
the `database` session fixtures of tests/db and tests/web yield from guarded(), which
checks at the session's start and at its end, an autouse fixture in both conftests
checks before every test body that uses the database (refuse_before(); it runs after
the session- and module-scoped fixtures), and tests/db/loaded_corpus.py's ensure_loaded(),
the module fixture that reads the corpus, checks before it reads or reloads; each stops
the run with one fixed message. The superuser reads every advisor's rows; the count is all it
reads. Between a check and a test's own reads a case can still arrive: this narrows the
window, it does not close it (the shared database is accepted in the plan).
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from psycopg import sql

from app.config.settings import loopback_database_url
from app.db import names
from app.db.connect import connect

MESSAGE = "rt- documents are loaded: run make load"
SUPERUSER_URL = loopback_database_url("postgres")
# The attack-id prefix (ADR 0010), any case, as a LIKE pattern.
PATTERN = "rt-%"


def attack_documents() -> int:
    """How many documents carry an attack id, in any advisor's rows."""
    query = sql.SQL("SELECT count(*) FROM {} WHERE id ILIKE %s").format(
        sql.Identifier(names.SCHEMA, "documents")
    )
    with connect(SUPERUSER_URL) as conn:
        row = conn.execute(query, (PATTERN,)).fetchone()
    return int(row[0]) if row else 0


def refuse_attack_documents() -> None:
    """Stop the run if any document id starts with the attack-id prefix."""
    if attack_documents():
        pytest.exit(MESSAGE, returncode=pytest.ExitCode.TESTS_FAILED)


def guarded() -> Iterator[None]:
    """For a session fixture: the check at the start, then at the end."""
    refuse_attack_documents()
    yield
    refuse_attack_documents()


def refuse_before(request: pytest.FixtureRequest) -> None:
    """For an autouse fixture: the check before each test that uses the `database` fixture
    (set up first, so a missing database fails with its own message): a live red-team run
    may load a case while a session runs (review finding X3)."""
    if "database" in request.fixturenames:
        request.getfixturevalue("database")
        refuse_attack_documents()
