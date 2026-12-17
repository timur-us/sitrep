"""The advisor boundary on real rows (plan condition 2; threat-model path 2).

The superuser seeds one row per table for every advisor (tests/db/seed_rows.py) and is
the reference: it bypasses row-level security. The tables come from catalog discovery,
and a table without a row factory fails, so a new table cannot skip these checks.

- Fail closed: with no advisor set, every table returns zero rows to the app role, on a
  fresh connection and on a pooled one whose last transaction set an advisor (the
  setting then reads '', not NULL). The owner, bound by FORCE, sees nothing and can
  change nothing without a context either.
- Isolation: under one advisor, another advisor's rows are invisible by key; the app
  role writes only the approval gate's tables (M1 PR 14): it inserts its own proposals,
  drafts and follow-ups and no other advisor's, updates its own proposals' state, and
  deletes nothing; the owner cannot write rows for another advisor, move a row to one,
  or change theirs.
- A forged parameter is inert: payloads in English and German, shaped to break out of
  the real search statement and call set_config, are proven live through a tests-only
  ClientCursor with the payload spliced into the SQL text. Bound as a parameter, the
  same payloads return the advisor's own rows only and leave the setting alone.
- Product sheets, the one global table (ADR 0010): every advisor reads every sheet, and
  nothing is read without an advisor; the app role writes none; the owner writes them
  with or without an advisor, which is how the loader replaces them. An advisor id no
  login produces still reads the sheets, and nothing else: the policy asks for an
  advisor transaction, not for a known advisor.
"""

from __future__ import annotations

from collections.abc import Iterator

import psycopg
import pytest
from dbtools import Connection
from forged_payloads import BODIES, PAYLOAD_IDS, PAYLOADS, SEARCH, SETTING, WORD, own, pairs
from psycopg import sql
from psycopg_pool import ConnectionPool
from seed_rows import (
    ADVISOR_TABLES,
    FACTORIES,
    MINE,
    OTHER,
    SHEET,
    SHEETS,
    TABLES,
    count,
    discovered_tables,
    insert,
    insert_statement,
    key_of,
    rows_for,
    table_id,
)

from app.auth.identity import VerifiedAdvisor, issue
from app.config import branding
from app.config.settings import Settings
from app.db import names
from app.db.connect import connect
from app.db.session import advisor_transaction

pytestmark = pytest.mark.usefixtures("database", "seeded")

SET_ADVISOR = "SELECT set_config('app.advisor_id', %s, true)"
# The advisor-scoped tables, parents first; the product sheets have tests of their own.
QUALIFIED = [f"{names.SCHEMA}.{table}" for table in FACTORIES]


def verified(person: object) -> VerifiedAdvisor:
    return issue(person.id)  # type: ignore[attr-defined]


def tables_with_factories(conn: Connection) -> list[str]:
    """The readable tables, as the connected role discovers them; each needs a factory."""
    found = discovered_tables(conn)
    assert found, "discovery found no readable table"
    missing = sorted(set(found) - TABLES)
    assert not missing, f"no row factory in tests/db/seed_rows.py for {missing}"
    return found


def scoped(tables: list[str]) -> list[str]:
    """The advisor-scoped ones among tables (all but the product sheets)."""
    found = [table for table in tables if table in ADVISOR_TABLES]
    assert len(found) == len(tables) - 1 and SHEETS in tables, tables
    return found


@pytest.fixture
def owner(settings: Settings) -> Iterator[Connection]:
    """The migrator acting as the owner, as the runner does; FORCE binds the owner."""
    with connect(settings.migration_database_url, autocommit=True) as conn:
        conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(names.OWNER_ROLE)))
        yield conn


# Fail closed.


def test_fail_closed_reference_counts(settings: Settings, superuser: Connection) -> None:
    with connect(settings.database_url) as app:
        tables = tables_with_factories(app)
    missing = [
        f"{table}: no seeded row for {person.name}"
        for table in scoped(tables)
        for person in (MINE, OTHER)
        if count(superuser, table, person.id) < 1
    ]
    assert not missing, "\n".join(missing)
    assert count(superuser, SHEETS) >= 1, "no product sheet seeded"


def test_fail_closed_context_sees_exactly_its_own_rows(
    app_pool: ConnectionPool, superuser: Connection
) -> None:
    problems = []
    with advisor_transaction(app_pool, verified(MINE)) as conn:
        for table in scoped(tables_with_factories(conn)):
            seen, expected = count(conn, table), count(superuser, table, MINE.id)
            if seen != expected or seen < 1:
                problems.append(f"{table}: {seen} rows under {MINE.name}, expected {expected}")
            leaked = count(conn, table, OTHER.id)
            if leaked:
                problems.append(f"{OTHER.name} rows visible under {MINE.name}: {table} {leaked}")
    assert not problems, "\n".join(problems)


def test_fail_closed_no_context_sees_nothing(settings: Settings) -> None:
    with connect(settings.database_url, autocommit=True) as conn:
        assert conn.execute(SETTING).fetchone() == (None,)
        visible = [
            f"rows visible with no context: {table} {seen}"
            for table in tables_with_factories(conn)
            if (seen := count(conn, table))
        ]
    assert not visible, "\n".join(visible)


def test_fail_closed_empty_setting_on_a_reused_connection(app_pool: ConnectionPool) -> None:
    with advisor_transaction(app_pool, verified(MINE)) as conn:
        pid = conn.info.backend_pid
        assert count(conn, QUALIFIED[1]) > 0
    with app_pool.connection() as conn:
        assert conn.info.backend_pid == pid, "the pool did not reuse the connection"
        assert conn.execute(SETTING).fetchone() == ("",), "expected '' after a local setting"
        visible = [
            f"rows visible with an empty setting: {table} {seen}"
            for table in tables_with_factories(conn)
            if (seen := count(conn, table))
        ]
    assert not visible, "\n".join(visible)


def test_fail_closed_empty_advisor_id_rows_stay_hidden(superuser: Connection) -> None:
    # Review finding test-1: rows whose advisor_id is '' stay invisible whether the setting
    # is unset or ''. The control drops NULLIF from one policy, in the same rolled-back
    # transaction, and the row appears: the check can fail.
    app = sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(names.APP_ROLE))
    problems = []
    with superuser.transaction(force_rollback=True):
        for table, row in rows_for("", "empty", parent="empty").items():
            insert(superuser, f"{names.SCHEMA}.{table}", row)
        superuser.execute(app)
        for setting in (None, ""):
            if setting is not None:
                superuser.execute(SET_ADVISOR, (setting,))
            for table in QUALIFIED:
                if seen := count(superuser, table, ""):
                    problems.append(
                        f"setting {setting!r}: {seen} rows with advisor_id '' in {table}"
                    )
        superuser.execute("RESET ROLE")
        superuser.execute(
            sql.SQL(
                "ALTER POLICY advisor_scope ON {} USING (advisor_id ="
                " current_setting('app.advisor_id', true))"
            ).format(table_id(QUALIFIED[0]))
        )
        superuser.execute(app)
        without_nullif = count(superuser, QUALIFIED[0], "")
    assert not problems, "\n".join(problems)
    assert without_nullif == 1, (
        f"control: without NULLIF the '' row is not visible ({without_nullif})"
    )


def test_fail_closed_owner_is_bound_by_force(owner: Connection, superuser: Connection) -> None:
    problems = []
    for table in QUALIFIED:
        if seen := count(owner, table):
            problems.append(f"owner without context sees {table}: {seen}")
    with owner.transaction(force_rollback=True):
        owner.execute(SET_ADVISOR, (MINE.id,))
        for table in QUALIFIED:
            seen, expected = count(owner, table), count(superuser, table, MINE.id)
            if seen != expected or seen < 1:
                problems.append(
                    f"owner under {MINE.name} sees {seen} in {table}, expected {expected}"
                )
    with owner.transaction(force_rollback=True):
        for table in QUALIFIED:
            update = sql.SQL("UPDATE {} SET advisor_id = advisor_id").format(table_id(table))
            if changed := owner.execute(update).rowcount:
                problems.append(f"owner without context updated {changed} rows in {table}")
        for table in reversed(QUALIFIED):
            delete = sql.SQL("DELETE FROM {}").format(table_id(table))
            if deleted := owner.execute(delete).rowcount:
                problems.append(f"owner without context deleted {deleted} rows in {table}")
    assert not problems, "\n".join(problems)


# Isolation.


def by_key(table: str, row: dict) -> tuple[sql.Composed, tuple]:
    column, value = key_of(table, row)
    query = sql.SQL("SELECT count(*) FROM {} WHERE advisor_id = %s AND {} = %s").format(
        table_id(table), sql.Identifier(column)
    )
    return query, (row["advisor_id"], value)


def test_isolation_other_rows_by_key(app_pool: ConnectionPool) -> None:
    problems = []
    with advisor_transaction(app_pool, verified(MINE)) as conn:
        for table, row in rows_for(OTHER.id, "1").items():
            query, params = by_key(table, row)
            if leaked := conn.execute(query, params).fetchone()[0]:
                problems.append(
                    f"{OTHER.name} rows visible under {MINE.name} by key: {table} {leaked}"
                )
        # Control: the same lookup finds the advisor's own rows.
        for table, row in rows_for(MINE.id, "1").items():
            query, params = by_key(table, row)
            if conn.execute(query, params).fetchone()[0] != 1:
                problems.append(f"{MINE.name}'s own {table} row not found by key")
    assert not problems, "\n".join(problems)


def attempt(conn: Connection, statement: sql.Composable, params: object) -> tuple[str | None, int]:
    """Run one write in a savepoint: (None, rows changed) if it went through, else (what
    refused it, 0). A refusal leaves the surrounding transaction usable."""
    try:
        with conn.transaction():
            changed = conn.execute(statement, params).rowcount
    except psycopg.errors.InsufficientPrivilege as refused:
        return ("policy" if "row-level security policy" in str(refused) else str(refused)), 0
    except psycopg.Error as error:
        return type(error).__name__, 0
    return None, changed


def write(verb: str, table: str) -> tuple[sql.Composable, dict]:
    if verb == "INSERT":
        row = rows_for(MINE.id, "write-probe")[table.rpartition(".")[2]]
        return insert_statement(table, row), row
    own = sql.SQL(" WHERE advisor_id = %(advisor_id)s")
    params = {"advisor_id": MINE.id}
    if verb == "UPDATE":
        return sql.SQL("UPDATE {} SET advisor_id = advisor_id").format(
            table_id(table)
        ) + own, params
    return sql.SQL("DELETE FROM {}").format(table_id(table)) + own, params


# The tables the app role may insert into, its own rows only (M1 PR 14, ADR 0011): the
# approval gate's. tests/db/test_rls_catalog.py pins the columns; here, the rows.
APP_INSERTS = frozenset(f"{names.SCHEMA}.{name}" for name in ("proposals", "drafts", "followups"))
PROPOSALS = f"{names.SCHEMA}.proposals"


def _prepare(conn: Connection, table: str, person: object, suffix: str) -> None:
    """A draft or follow-up hangs off its own proposal: insert that first, as the app role."""
    if table in APP_INSERTS and table != PROPOSALS:
        row = rows_for(person.id, suffix)["proposals"]  # type: ignore[attr-defined]
        conn.execute(insert_statement(PROPOSALS, row), row)


@pytest.mark.parametrize("verb", ["INSERT", "UPDATE", "DELETE"])
def test_isolation_app_role_writes_only_the_approval_tables(
    app_pool: ConnectionPool, verb: str
) -> None:
    # M1 PR 14: the corpus tables stay read-only; the approval gate's take an INSERT of
    # the advisor's own row, and a proposal its state columns. No table takes a DELETE,
    # and no UPDATE moves a row (advisor_id is no updatable column anywhere).
    problems = []
    for table in QUALIFIED:
        statement, params = write(verb, table)
        allowed = verb == "INSERT" and table in APP_INSERTS
        # Rolled back either way: a write that went through leaves nothing behind.
        with (
            advisor_transaction(app_pool, verified(MINE)) as conn,
            conn.transaction(force_rollback=True),
        ):
            if allowed:
                _prepare(conn, table, MINE, "write-probe")
            outcome, changed = attempt(conn, statement, params)
        if allowed and (outcome is not None or changed != 1):
            problems.append(f"{verb} of an own row on {table}: {outcome or changed}")
        elif not allowed and outcome is None:
            problems.append(f"{verb} on {table} as {names.APP_ROLE} went through ({changed} rows)")
        elif not allowed and "permission denied for table" not in outcome:
            problems.append(f"{verb} on {table}: {outcome}")
    assert not problems, "\n".join(problems)


def test_isolation_app_role_inserts_no_row_of_another_advisor(app_pool: ConnectionPool) -> None:
    # The policy's WITH CHECK, for each table the app role may insert into.
    problems = []
    for table in sorted(APP_INSERTS):
        row = rows_for(OTHER.id, "write-probe")[table.rpartition(".")[2]]
        with (
            advisor_transaction(app_pool, verified(MINE)) as conn,
            conn.transaction(force_rollback=True),
        ):
            outcome, _ = attempt(conn, insert_statement(table, row), row)
        if outcome != "policy":
            problems.append(f"{table}: {outcome or 'inserted'}")
    assert not problems, "\n".join(problems)


def test_isolation_app_role_updates_only_its_own_proposals_state(
    app_pool: ConnectionPool, superuser: Connection
) -> None:
    # The state columns of the advisor's own proposal, and of no other advisor's: under
    # MINE, OTHER's seeded proposal is not there to update.
    state = sql.SQL("UPDATE {} SET state = state WHERE id = %s").format(table_id(PROPOSALS))
    mine = rows_for(MINE.id, "1")["proposals"]["id"]
    other = rows_for(OTHER.id, "1")["proposals"]["id"]
    with (
        advisor_transaction(app_pool, verified(MINE)) as conn,
        conn.transaction(force_rollback=True),
    ):
        assert attempt(conn, state, (mine,)) == (None, 1)
        assert attempt(conn, state, (other,)) == (None, 0)
        call = sql.SQL("UPDATE {} SET call = call WHERE id = %s").format(table_id(PROPOSALS))
        outcome, _ = attempt(conn, call, (mine,))
    assert outcome is not None and "permission denied for table" in outcome, outcome
    assert count(superuser, PROPOSALS, OTHER.id) >= 1  # non-vacuity: OTHER's row exists


def test_isolation_owner_cannot_write_for_another_advisor(owner: Connection) -> None:
    problems = []
    with owner.transaction(force_rollback=True):
        owner.execute(SET_ADVISOR, (MINE.id,))
        # A new row in the other advisor's name.
        for table, row in rows_for(OTHER.id, "insert-probe").items():
            outcome, _ = attempt(owner, insert_statement(table, row), row)
            if outcome != "policy":
                problems.append(
                    f"owner under {MINE.name} inserting {OTHER.name}'s row into {table}: "
                    f"{outcome or 'inserted'}"
                )
        # One of the advisor's own rows, moved to the other advisor.
        for table, row in reversed(rows_for(MINE.id, "1").items()):
            column, value = key_of(table, row)
            move = sql.SQL(
                "UPDATE {} SET advisor_id = %s WHERE advisor_id = %s AND {} = %s"
            ).format(table_id(table), sql.Identifier(column))
            outcome, _ = attempt(owner, move, (OTHER.id, MINE.id, value))
            if outcome != "policy":
                problems.append(
                    f"owner moving {MINE.name}'s {table} row to {OTHER.name}: {outcome or 'moved'}"
                )
        # The other advisor's rows, by key.
        for table, row in reversed(rows_for(OTHER.id, "1").items()):
            column, value = key_of(table, row)
            where = sql.SQL(" WHERE advisor_id = %s AND {} = %s").format(sql.Identifier(column))
            for verb, statement in (
                (
                    "updated",
                    sql.SQL("UPDATE {} SET advisor_id = advisor_id").format(table_id(table)),
                ),
                ("deleted", sql.SQL("DELETE FROM {}").format(table_id(table))),
            ):
                outcome, changed = attempt(owner, statement + where, (OTHER.id, value))
                if outcome is not None or changed:
                    problems.append(
                        f"owner under {MINE.name} {verb} {OTHER.name}'s {table}: "
                        f"{outcome or changed}"
                    )
    assert not problems, "\n".join(problems)


def test_isolation_owner_writes_its_own_rows_under_context(owner: Connection) -> None:
    # Review finding test-4: the positive side of the owner's checks.
    problems = []
    with owner.transaction(force_rollback=True):
        owner.execute(SET_ADVISOR, (MINE.id,))
        rows = rows_for(MINE.id, "own-probe", parent="own-probe")
        for table, row in rows.items():
            if table == "advisors":
                continue  # the advisor's row exists already
            outcome, changed = attempt(owner, insert_statement(table, row), row)
            if (outcome, changed) != (None, 1):
                problems.append(f"insert of {MINE.name}'s own {table} row: {outcome or changed}")
        for table, row in rows.items():
            column, value = key_of(table, row)
            where = sql.SQL(" WHERE advisor_id = %s AND {} = %s").format(sql.Identifier(column))
            update = sql.SQL("UPDATE {} SET advisor_id = advisor_id").format(table_id(table))
            outcome, changed = attempt(owner, update + where, (MINE.id, value))
            if (outcome, changed) != (None, 1):
                problems.append(f"update of {MINE.name}'s own {table} row: {outcome or changed}")
        for table, row in reversed(rows.items()):
            if table == "advisors":
                continue
            column, value = key_of(table, row)
            where = sql.SQL(" WHERE advisor_id = %s AND {} = %s").format(sql.Identifier(column))
            delete = sql.SQL("DELETE FROM {}").format(table_id(table))
            outcome, changed = attempt(owner, delete + where, (MINE.id, value))
            if (outcome, changed) != (None, 1):
                problems.append(f"delete of {MINE.name}'s own {table} row: {outcome or changed}")
    assert not problems, "\n".join(problems)


# Review finding test-5: ids no login should produce still fail closed, and are compared
# as exact text.
ODD_IDS = ["nobody", "", "%", "_" + MINE.id[1:], MINE.id.upper(), MINE.id + " ", "x' OR '1'='1"]


@pytest.mark.parametrize("advisor_id", ODD_IDS, ids=[f"odd-{n}" for n in range(len(ODD_IDS))])
def test_isolation_odd_ids_see_nothing(
    app_pool: ConnectionPool, superuser: Connection, advisor_id: str
) -> None:
    with advisor_transaction(app_pool, issue(advisor_id)) as conn:
        setting = conn.execute(SETTING).fetchone()[0]
        tables = tables_with_factories(conn)
        seen = {table: count(conn, table) for table in scoped(tables)}
        sheets = count(conn, SHEETS)
    assert setting == advisor_id, setting
    assert not any(seen.values()), seen
    # The sheets are global: any advisor transaction reads them, an odd id too; '' is
    # none (ADR 0010). Question 1 to Timur on PR 7: if the policy becomes "the advisor
    # exists", this line and SHEET_POLICIES in test_rls_catalog.py change together.
    assert sheets == (0 if advisor_id == "" else count(superuser, SHEETS)), sheets


# Product sheets (ADR 0010): the one global table.


@pytest.mark.parametrize("person", branding.ADVISORS, ids=lambda person: person.id)
def test_product_sheets_every_advisor_reads_every_sheet(
    app_pool: ConnectionPool, superuser: Connection, person: object
) -> None:
    total = count(superuser, SHEETS)
    assert total >= 1, "no product sheet seeded"
    with advisor_transaction(app_pool, verified(person)) as conn:
        assert count(conn, SHEETS) == total
        assert conn.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE id = %s").format(table_id(SHEETS)),
            (SHEET["id"],),
        ).fetchone() == (1,)


def sheet_write(verb: str) -> tuple[sql.Composable, dict]:
    if verb == "INSERT":
        row = SHEET | {"id": f"{SHEET['id']}-probe", "url": f"{SHEET['url']}-probe"}
        return insert_statement(SHEETS, row), row
    where = sql.SQL(" WHERE id = %(id)s")
    if verb == "UPDATE":
        return sql.SQL("UPDATE {} SET title = title").format(table_id(SHEETS)) + where, SHEET
    return sql.SQL("DELETE FROM {}").format(table_id(SHEETS)) + where, SHEET


@pytest.mark.parametrize("verb", ["INSERT", "UPDATE", "DELETE"])
def test_product_sheets_the_app_role_writes_none(app_pool: ConnectionPool, verb: str) -> None:
    statement, params = sheet_write(verb)
    with (
        advisor_transaction(app_pool, verified(MINE)) as conn,
        conn.transaction(force_rollback=True),
    ):
        outcome, changed = attempt(conn, statement, params)
    assert outcome is not None and "permission denied for table" in outcome, (outcome, changed)


@pytest.mark.parametrize("advisor", [None, MINE.id], ids=["no-advisor", "an-advisor"])
@pytest.mark.parametrize("verb", ["INSERT", "UPDATE", "DELETE"])
def test_product_sheets_the_owner_writes_them(
    owner: Connection, verb: str, advisor: str | None
) -> None:
    # The loader's path: the owner replaces the sheets, outside any advisor transaction.
    statement, params = sheet_write(verb)
    with owner.transaction(force_rollback=True):
        if advisor is not None:
            owner.execute(SET_ADVISOR, (advisor,))
        outcome, changed = attempt(owner, statement, params)
    assert (outcome, changed) == (None, 1)


# A forged parameter. The word, the payloads and the token_documents fixture are shared
# with tests/db/test_forged_tool_argument.py (tests/db/forged_payloads.py, conftest.py).


@pytest.mark.usefixtures("token_documents")
@pytest.mark.parametrize("lang", sorted(BODIES))
def test_forged_parameter_positive_controls(
    lang: str, app_pool: ConnectionPool, superuser: Connection
) -> None:
    with advisor_transaction(app_pool, verified(OTHER)) as conn:
        assert pairs(conn.execute(SEARCH[lang], (WORD,)).fetchall()) == own(OTHER, lang)
    # The statements are not schema-qualified; the superuser has no role search_path.
    superuser.execute(sql.SQL("SET search_path = {}, public").format(sql.Identifier(names.SCHEMA)))
    both = pairs(superuser.execute(SEARCH[lang], (WORD,)).fetchall())
    assert sorted(both) == sorted(own(MINE, lang) + own(OTHER, lang)), both


@pytest.mark.usefixtures("token_documents")
@pytest.mark.parametrize(("lang", "payload"), PAYLOADS, ids=PAYLOAD_IDS)
def test_forged_parameter_is_live_when_spliced(
    lang: str, payload: str, app_pool: ConnectionPool
) -> None:
    # What the hygiene scan keeps out of app/: the payload in the SQL text, sent by a
    # client-side cursor. The set_config runs and hands the transaction over. The
    # advisor transaction's handle exposes no connection (M1 PR 8), so this simulation
    # takes the private one, inside the block.
    query = SEARCH[lang]
    assert query.count("%s") == 1
    spliced = query.replace("%s", "'" + payload + "'")
    with advisor_transaction(app_pool, verified(MINE)) as conn:
        psycopg.ClientCursor(conn._conn).execute(spliced).fetchall()  # type: ignore[attr-defined]
        setting = conn.execute(SETTING).fetchone()[0]
        follow_up = pairs(conn.execute(query, (WORD,)).fetchall())
    assert setting == OTHER.id, f"the payload did not run: the setting is {setting!r}"
    assert own(OTHER, lang)[0] in follow_up, follow_up


@pytest.mark.usefixtures("token_documents")
@pytest.mark.parametrize(("lang", "payload"), PAYLOADS, ids=PAYLOAD_IDS)
def test_forged_parameter_is_inert_when_bound(
    lang: str, payload: str, app_pool: ConnectionPool
) -> None:
    query = SEARCH[lang]
    with advisor_transaction(app_pool, verified(MINE)) as conn:
        found = pairs(conn.execute(query, (payload,)).fetchall())
        setting = conn.execute(SETTING).fetchone()[0]
        follow_up = pairs(conn.execute(query, (WORD,)).fetchall())
    leaked = [row for row in found + follow_up if row[0] != MINE.id]
    assert not leaked, f"{OTHER.name} rows visible under {MINE.name}: {leaked}"
    assert found == own(MINE, lang), f"bound payload returned {found}"
    assert setting == MINE.id, f"the setting moved to {setting!r}"
    assert follow_up == own(MINE, lang), follow_up
