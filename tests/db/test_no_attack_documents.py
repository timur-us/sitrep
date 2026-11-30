"""The database tests refuse attack documents (M1 PR 17a-2, item 8 of the plan).

`make redteam-live` loads one case's `rt-` documents into the shared Compose database at a
time, and its trap puts the plain corpus back. Should one survive, or arrive while a
session runs, every test session in tests/db and tests/web stops, at its start, before
any test that uses the database, or at its end, with one fixed message (review finding
X3 added the check before each test).
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
from pathlib import Path

import attack_documents
import pytest
from dbtools import Connection
from psycopg import sql
from repo_files import ROOT
from seed_rows import MINE, insert, rows_for

from app.db import names

CONFTESTS = ("tests/db/conftest.py", "tests/web/conftest.py")
# The prefix in any case (ADR 0010 compares it case-insensitively; review finding T15).
PROBES = ("rt-probe-refusal-1", "RT-Probe-Refusal-2")


@pytest.fixture(params=PROBES)
def plant(
    request: pytest.FixtureRequest, seeded: None, superuser: Connection
) -> Iterator[Callable[[], None]]:
    """plant() writes one mailbox document with an attack id; it is deleted afterwards."""
    probe = request.param

    def planting() -> None:
        row = {
            "advisor_id": MINE.id,
            "id": probe,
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
            (probe,),
        )


def test_a_clean_database_passes(seeded: None) -> None:
    attack_documents.refuse_attack_documents()


def test_an_attack_document_stops_the_run(plant: Callable[[], None]) -> None:
    plant()
    with pytest.raises(pytest.exit.Exception) as stopped:
        attack_documents.refuse_attack_documents()
    assert stopped.value.msg == "rt- documents are loaded: run make load"
    assert stopped.value.returncode == 1


def test_the_check_runs_at_the_start(plant: Callable[[], None]) -> None:
    plant()
    session = attack_documents.guarded()
    with pytest.raises(pytest.exit.Exception):
        next(session)


def test_the_check_runs_at_the_end(plant: Callable[[], None]) -> None:
    session = attack_documents.guarded()
    next(session)  # clean at the start
    plant()
    with pytest.raises(pytest.exit.Exception):
        next(session, None)


def test_the_check_runs_before_a_test_that_uses_the_database(
    plant: Callable[[], None], request: pytest.FixtureRequest
) -> None:
    plant()
    with pytest.raises(pytest.exit.Exception):
        attack_documents.refuse_before(request)


def test_a_module_that_loads_the_corpus_stops_instead_of_reloading(
    plant: Callable[[], None], tmp_path: Path, superuser: Connection
) -> None:
    # Re-review: a module fixture runs before the per-test check; a reload there would
    # delete a case a live run is recording. ensure_loaded() stops the run instead.
    from loaded_corpus import ensure_loaded

    plant()
    with pytest.raises(pytest.exit.Exception):
        ensure_loaded(object(), tmp_path)  # type: ignore[arg-type]
    count = superuser.execute(
        sql.SQL("SELECT count(*) FROM {} WHERE id ILIKE %s").format(
            sql.Identifier(names.SCHEMA, "documents")
        ),
        ("rt-%",),
    ).fetchone()
    assert count == (1,), "the planted document was removed"


def _fixture(rel: str, name: str) -> ast.FunctionDef | None:
    tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
    return next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name), None)


def _calls(node: ast.AST, text: str) -> list[ast.AST]:
    return [
        item for item in ast.walk(node) if isinstance(item, ast.Call) and ast.unparse(item) == text
    ]


@pytest.mark.parametrize("rel", CONFTESTS)
def test_each_session_fixture_runs_the_check(rel: str) -> None:
    fixture = _fixture(rel, "database")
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


@pytest.mark.parametrize("rel", CONFTESTS)
def test_each_conftest_checks_before_every_test(rel: str) -> None:
    fixture = _fixture(rel, "no_attack_documents")
    assert fixture is not None, f"{rel} has no no_attack_documents fixture"
    decorators = [ast.unparse(item) for item in fixture.decorator_list]
    assert decorators == ["pytest.fixture(autouse=True)"], decorators
    assert len(_calls(fixture, "attack_documents.refuse_before(request)")) == 1, rel
