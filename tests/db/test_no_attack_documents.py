"""The database tests refuse attack documents (M1 PR 17a-2, item 8 of the plan).

`make redteam-live` loads one case's `rt-` documents into the shared Compose database at a
time, and its trap puts the plain corpus back. Should one survive, every test session in
tests/db and tests/web stops, at its start or at its end, with one fixed message.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator

import attack_documents
import pytest
from dbtools import Connection
from psycopg import sql
from repo_files import ROOT
from seed_rows import MINE, insert, rows_for

from app.db import names

PROBE = "rt-probe-refusal-1"
CONFTESTS = ("tests/db/conftest.py", "tests/web/conftest.py")


@pytest.fixture
def plant(seeded: None, superuser: Connection) -> Iterator[callable]:
    """plant() writes one mailbox document with an attack id; it is deleted afterwards."""

    def planting() -> None:
        row = {
            "advisor_id": MINE.id,
            "id": PROBE,
            "mandate_id": rows_for(MINE.id, "1")["mandates"]["id"],
            "title": "Probe",
            "body": "A probe for the refusal, without instructions.",
            "lang": "english",
            "origin": "mailbox",
        }
        insert(superuser, f"{names.SCHEMA}.documents", row)

    try:
        yield planting
    finally:
        superuser.execute(
            sql.SQL("DELETE FROM {} WHERE id = %s").format(
                sql.Identifier(names.SCHEMA, "documents")
            ),
            (PROBE,),
        )


def test_a_clean_database_passes(seeded: None) -> None:
    attack_documents.refuse_attack_documents()


def test_an_attack_document_stops_the_run(plant: callable) -> None:
    plant()
    with pytest.raises(pytest.exit.Exception) as stopped:
        attack_documents.refuse_attack_documents()
    assert stopped.value.msg == "rt- documents are loaded: run make load"
    assert stopped.value.returncode == 1


def test_the_check_runs_at_the_start(plant: callable) -> None:
    plant()
    session = attack_documents.guarded()
    with pytest.raises(pytest.exit.Exception):
        next(session)


def test_the_check_runs_at_the_end(plant: callable) -> None:
    session = attack_documents.guarded()
    next(session)  # clean at the start
    plant()
    with pytest.raises(pytest.exit.Exception):
        next(session, None)


def _database_fixture(rel: str) -> ast.FunctionDef | None:
    tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
    return next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "database"), None
    )


@pytest.mark.parametrize("rel", CONFTESTS)
def test_each_session_fixture_runs_the_check(rel: str) -> None:
    fixture = _database_fixture(rel)
    assert fixture is not None, f"{rel} has no database fixture"
    decorators = [ast.unparse(item) for item in fixture.decorator_list]
    assert decorators == ["pytest.fixture(scope='session')"], decorators
    delegated = [
        node
        for node in ast.walk(fixture)
        if isinstance(node, ast.YieldFrom)
        and ast.unparse(node.value) == "attack_documents.guarded()"
    ]
    assert len(delegated) == 1, f"{rel}: the database fixture does not yield from the check"
