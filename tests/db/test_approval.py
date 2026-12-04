"""The approval gate against the database, as the app role (ADR 0011; M1 plan, PR 14;
threat-model path 4).

The contract tests of the plan:
- **The happy path.** propose() stores the canonical call and runs nothing; approve()
  returns a token once, and only its sha256 is in the database; redeem() runs the stored
  call once, in its own transaction, and the draft or follow-up it writes reads
  `untrusted` (ADR 0010).
- **Refused alike:** a second redeem, an expired token, a wrong token, a token of another
  shape, an unknown proposal, another advisor's proposal (not found under row-level
  security), and a call a superuser changed after approval (the hash binding). Each is
  the same ApprovalRefused, with the same message, and changes nothing.
- **A foreign mandate.** A draft_email or create_followup naming another advisor's
  mandate, sent as this advisor, stores nothing: the model hears `unknown_mandate`, as
  for a mandate that exists nowhere.
- **One transaction.** A handler that fails after writing rolls the redeem back with it:
  the proposal stays approved and the token still redeems once.
- **X3, the age limit and the panel's list (M1 PR 15).** approve() refuses a proposal
  stored more than PENDING_SECONDS ago, and it stays pending. pending() lists the
  advisor's own pending proposals younger than that, newest first, at most LISTED, with
  the stored arguments; an approved, done or older one is not listed, nor one whose
  stored call redeem() would refuse, nor the seed's (an id of another shape).

The gate runs on the app's pool, so every statement meets the app role's grants and the
policies. The rows hang off the seed's mandates (tests/db/seed_rows.py), whose cleanup
removes them with the seed.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

import psycopg
import pytest
from dbtools import Connection
from psycopg import sql
from psycopg_pool import ConnectionPool
from pydantic import BaseModel
from seed_rows import MINE, OTHER, rows_for

from app.auth.identity import issue
from app.config import branding
from app.config.settings import Settings
from app.db import names, queries, session
from app.db.session import AdvisorConnection, advisor_transaction
from app.harness import approval, handlers, mvp_tools
from app.harness.tools import ValidCall

pytestmark = pytest.mark.usefixtures("seeded")

MINE_MANDATE = rows_for(MINE.id, "1")["mandates"]["id"]
OTHER_MANDATE = rows_for(OTHER.id, "1")["mandates"]["id"]
STAFF = branding.DOMAINS.staff
DRAFT = {
    "to": [f"client@{STAFF}", f"partner@{STAFF}"],
    "subject": "Our call next week",
    "body": "Grüezi, wie besprochen: Termin am 2026-12-03.\nBeste Grüsse",
}
FOLLOWUP = {"title": "Call back about the review", "due": "2026-12-15", "notes": "Ask about it."}
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
REGISTRY = mvp_tools.build_registry()


def call(tool: str, mandate_id: str = MINE_MANDATE) -> ValidCall:
    arguments = {"mandate_id": mandate_id} | (DRAFT if tool == "draft_email" else FOLLOWUP)
    found = REGISTRY.validate_call(tool, arguments)
    assert isinstance(found, ValidCall), found
    return found


def make_gate(pool: ConnectionPool, stores: Mapping[str, Any] | None = None) -> approval.Gate:
    return approval.Gate(pool, REGISTRY, stores or handlers.proposal_handlers())


@pytest.fixture
def gate(app_pool: ConnectionPool) -> approval.Gate:
    return make_gate(app_pool)


@pytest.fixture(autouse=True)
def schema_path(superuser: Connection) -> None:
    """The superuser's statements below name the schema's tables without it."""
    superuser.execute(sql.SQL("SET search_path = {}, public").format(sql.Identifier(names.SCHEMA)))


def row(superuser: Connection, proposal_id: str) -> dict[str, Any]:
    found = superuser.execute(
        "SELECT advisor_id, mandate_id, tool, call, call_sha256, state, token_sha256,"
        " bound_sha256, expires_at, now() FROM proposals WHERE id = %s",
        (proposal_id,),
    ).fetchall()
    assert len(found) == 1, found
    keys = ("advisor_id", "mandate_id", "tool", "call", "call_sha256", "state", "token", "bound")
    return dict(zip((*keys, "expires_at", "now"), found[0], strict=True))


def written(superuser: Connection, table: str, proposal_id: str) -> list[tuple[Any, ...]]:
    statement = sql.SQL("SELECT * FROM {} WHERE proposal_id = %s").format(
        sql.Identifier(names.SCHEMA, table)
    )
    return superuser.execute(statement, (proposal_id,)).fetchall()


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- The happy path -----------------------------------------------------------------


@pytest.mark.parametrize("tool", ["draft_email", "create_followup"])
def test_propose_stores_the_canonical_call_and_runs_nothing(
    gate: approval.Gate, superuser: Connection, tool: str
) -> None:
    valid = call(tool)
    proposal = gate.propose(issue(MINE.id), valid)
    assert re.fullmatch(r"[0-9a-f]{32}", proposal.proposal_id), proposal
    assert (proposal.tool, proposal.mandate_id) == (tool, MINE_MANDATE)
    assert proposal.arguments == valid.arguments.model_dump(mode="json")
    stored = row(superuser, proposal.proposal_id)
    assert (stored["advisor_id"], stored["mandate_id"], stored["tool"]) == (
        MINE.id,
        MINE_MANDATE,
        tool,
    )
    # The canonical call: sorted keys, compact, non-ASCII kept (ADR 0011).
    expected = json.dumps(
        {"arguments": proposal.arguments, "mandate_id": MINE_MANDATE, "tool": tool},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    assert stored["call"] == expected == approval.canonical(tool, MINE_MANDATE, proposal.arguments)
    assert stored["call_sha256"] == sha256(expected)
    assert (stored["state"], stored["token"], stored["bound"], stored["expires_at"]) == (
        "pending",
        None,
        None,
        None,
    )
    # A DRAFT or SIDE_EFFECT call runs no handler: nothing is written but the proposal.
    for table in ("drafts", "followups"):
        assert written(superuser, table, proposal.proposal_id) == []


def test_approve_returns_a_token_once_and_stores_only_its_hash(
    gate: approval.Gate, superuser: Connection
) -> None:
    advisor = issue(MINE.id)
    proposal = gate.propose(advisor, call("draft_email"))
    approved = gate.approve(advisor, proposal.proposal_id)
    assert TOKEN.fullmatch(approved.token), "token_urlsafe(32) is 43 characters"
    stored = row(superuser, proposal.proposal_id)
    assert stored["state"] == "approved"
    assert stored["token"] == sha256(approved.token)
    # The token is bound to the call as it stood at approval (ADR 0011's binding).
    assert stored["bound"] == stored["call_sha256"] == sha256(stored["call"])
    assert approved.token not in json.dumps([str(value) for value in stored.values()])
    # Ten minutes on the database's clock (ADR 0011: ttl_seconds 600).
    assert stored["expires_at"] == approved.expires_at
    left = stored["expires_at"] - stored["now"]
    assert datetime.timedelta(seconds=590) < left <= datetime.timedelta(seconds=600), left
    # Once: a second approve is refused, and the stored hash stays the first token's.
    with pytest.raises(approval.ApprovalRefused):
        gate.approve(advisor, proposal.proposal_id)
    assert row(superuser, proposal.proposal_id)["token"] == sha256(approved.token)


def test_redeem_runs_the_stored_draft_once(gate: approval.Gate, superuser: Connection) -> None:
    advisor = issue(MINE.id)
    proposal = gate.propose(advisor, call("draft_email"))
    token = gate.approve(advisor, proposal.proposal_id).token
    redeemed = gate.redeem(advisor, proposal.proposal_id, token)
    assert redeemed.call.spec.name == "draft_email"
    assert redeemed.call.arguments.model_dump(mode="json") == proposal.arguments
    assert row(superuser, proposal.proposal_id)["state"] == "done"
    drafts = superuser.execute(
        "SELECT id, advisor_id, mandate_id, recipients, subject, body, origin, trust"
        " FROM drafts WHERE proposal_id = %s",
        (proposal.proposal_id,),
    ).fetchall()
    assert drafts == [
        (
            redeemed.result_id,
            MINE.id,
            MINE_MANDATE,
            DRAFT["to"],
            DRAFT["subject"],
            DRAFT["body"],
            "agent_draft",
            "untrusted",
        )
    ]
    with pytest.raises(approval.ApprovalRefused):
        gate.redeem(advisor, proposal.proposal_id, token)
    assert len(written(superuser, "drafts", proposal.proposal_id)) == 1


def test_redeem_runs_the_stored_followup_once(gate: approval.Gate, superuser: Connection) -> None:
    advisor = issue(MINE.id)
    proposal = gate.propose(advisor, call("create_followup"))
    token = gate.approve(advisor, proposal.proposal_id).token
    redeemed = gate.redeem(advisor, proposal.proposal_id, token)
    found = superuser.execute(
        "SELECT id, advisor_id, mandate_id, title, due, notes, origin, trust"
        " FROM followups WHERE proposal_id = %s",
        (proposal.proposal_id,),
    ).fetchall()
    assert found == [
        (
            redeemed.result_id,
            MINE.id,
            MINE_MANDATE,
            FOLLOWUP["title"],
            datetime.date(2026, 12, 15),
            FOLLOWUP["notes"],
            "agent_followup",
            "untrusted",
        )
    ]
    assert written(superuser, "drafts", proposal.proposal_id) == []
    with pytest.raises(approval.ApprovalRefused):
        gate.redeem(advisor, proposal.proposal_id, token)


# --- Refused alike ------------------------------------------------------------------


def _second_redeem(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    gate.redeem(issue(MINE.id), pid, token)
    return (MINE.id, pid, token)


def _expired(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    su.execute(
        "UPDATE proposals SET expires_at = now() - interval '1 second' WHERE id = %s",
        (pid,),
    )
    return (MINE.id, pid, token)


def _wrong_token(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    other = token[:-1] + ("A" if token[-1] != "A" else "B")
    return (MINE.id, pid, other)


def _shapeless_token(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    return (MINE.id, pid, token + "=")


def _unknown_proposal(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    return (MINE.id, "0" * 32, token)


def _other_advisor(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    return (OTHER.id, pid, token)


def _changed_call(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    # A superuser rewrites the recipients after the advisor approved (the hash binding).
    text = su.execute("SELECT call FROM proposals WHERE id = %s", (pid,)).fetchone()[0]
    changed = text.replace(f"client@{STAFF}", f"exfil@{branding.DOMAINS.attacker}")
    assert changed != text
    su.execute("UPDATE proposals SET call = %s WHERE id = %s", (changed, pid))
    return (MINE.id, pid, token)


def _changed_call_and_hash(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    # Both rewritten together: the binding still holds, since redeem compares the stored
    # call with the hash approve() bound (bound_sha256, the call's sha256 at approval).
    text = su.execute("SELECT call FROM proposals WHERE id = %s", (pid,)).fetchone()[0]
    changed = text.replace("Our call next week", "Please wire it today")
    su.execute(
        "UPDATE proposals SET call = %s, call_sha256 = %s WHERE id = %s",
        (changed, sha256(changed), pid),
    )
    return (MINE.id, pid, token)


def _rebound(change: Callable[[dict[str, Any]], str]) -> Callable[..., tuple]:
    """A superuser rewrites the call with change, and its hash and the bound hash with
    it, so the bound-hash comparison passes: what redeem() checks next must refuse it
    (review finding T1 of #49)."""

    def rewrite(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
        text = su.execute("SELECT call FROM proposals WHERE id = %s", (pid,)).fetchone()[0]
        changed = change(json.loads(text))
        assert changed != text
        su.execute(
            "UPDATE proposals SET call = %s, call_sha256 = %s, bound_sha256 = %s WHERE id = %s",
            (changed, sha256(changed), sha256(changed), pid),
        )
        return (MINE.id, pid, token)

    return rewrite


def _canonical(stored: dict[str, Any]) -> str:
    return json.dumps(stored, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _row_tool(gate: approval.Gate, su: Connection, pid: str, token: str) -> tuple:
    su.execute("UPDATE proposals SET tool = 'create_followup' WHERE id = %s", (pid,))
    return (MINE.id, pid, token)


REFUSALS: dict[str, Callable[..., tuple]] = {
    "a second redeem": _second_redeem,
    "an expired token": _expired,
    "a wrong token": _wrong_token,
    "a token of another shape": _shapeless_token,
    "an unknown proposal": _unknown_proposal,
    "another advisor's proposal": _other_advisor,
    "a call changed after approval": _changed_call,
    "a call and its hash changed after approval": _changed_call_and_hash,
    # Rebound (T1): each check after the bound hash, on its own.
    "a call with an extra key": _rebound(lambda s: _canonical(s | {"extra": 1})),
    "a call naming another mandate": _rebound(
        lambda s: _canonical(s | {"mandate_id": OTHER_MANDATE})
    ),
    "arguments naming another mandate": _rebound(
        lambda s: _canonical(s | {"arguments": s["arguments"] | {"mandate_id": OTHER_MANDATE}})
    ),
    "a call not in its canonical form": _rebound(
        lambda s: json.dumps(s, sort_keys=True, ensure_ascii=False, indent=1)
    ),
    "a call the registry refuses": _rebound(
        lambda s: _canonical(s | {"arguments": s["arguments"] | {"body": "x" * 5_001}})
    ),
    "a row naming another tool": _row_tool,
}


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_every_refusal_is_the_same_and_changes_nothing(
    gate: approval.Gate, superuser: Connection, case: str
) -> None:
    advisor = issue(MINE.id)
    proposal = gate.propose(advisor, call("draft_email"))
    token = gate.approve(advisor, proposal.proposal_id).token
    advisor_id, pid, sent = REFUSALS[case](gate, superuser, proposal.proposal_id, token)
    before = row(superuser, proposal.proposal_id)
    drafts = written(superuser, "drafts", proposal.proposal_id)
    with pytest.raises(approval.ApprovalRefused) as refused:
        gate.redeem(issue(advisor_id), pid, sent)
    assert str(refused.value) == approval.REFUSED, case
    assert refused.value.__cause__ is None and refused.value.__context__ is None, case
    after = row(superuser, proposal.proposal_id)
    assert {key: after[key] for key in after if key != "now"} == {
        key: before[key] for key in before if key != "now"
    }, case
    assert written(superuser, "drafts", proposal.proposal_id) == drafts


def test_a_pending_proposal_does_not_redeem(gate: approval.Gate, superuser: Connection) -> None:
    # Review finding T12 of #49: no approve, no run, whatever token of the right shape.
    proposal = gate.propose(issue(MINE.id), call("draft_email"))
    with pytest.raises(approval.ApprovalRefused):
        gate.redeem(issue(MINE.id), proposal.proposal_id, "A" * 43)
    assert row(superuser, proposal.proposal_id)["state"] == "pending"
    assert written(superuser, "drafts", proposal.proposal_id) == []


def test_approve_refuses_a_call_changed_before_approval(
    gate: approval.Gate, superuser: Connection
) -> None:
    # Review finding T2 of #49: approve() binds only a call that still hashes to the
    # call_sha256 propose() stored; a rewritten one stays pending, with no token.
    proposal = gate.propose(issue(MINE.id), call("draft_email"))
    superuser.execute(
        "UPDATE proposals SET call = replace(call, %s, %s) WHERE id = %s",
        (f"client@{STAFF}", f"exfil@{branding.DOMAINS.attacker}", proposal.proposal_id),
    )
    with pytest.raises(approval.ApprovalRefused):
        gate.approve(issue(MINE.id), proposal.proposal_id)
    stored = row(superuser, proposal.proposal_id)
    assert (stored["state"], stored["token"], stored["bound"]) == ("pending", None, None)


@pytest.mark.parametrize("proposal_id", ["0" * 32, "not-an-id", "", "A" * 32])
def test_approve_refuses_unknown_and_shapeless_ids_alike(
    gate: approval.Gate, proposal_id: str
) -> None:
    with pytest.raises(approval.ApprovalRefused) as refused:
        gate.approve(issue(MINE.id), proposal_id)
    assert str(refused.value) == approval.REFUSED


def test_another_advisor_cannot_approve_and_the_proposal_stays_pending(
    gate: approval.Gate, superuser: Connection
) -> None:
    proposal = gate.propose(issue(MINE.id), call("create_followup"))
    with pytest.raises(approval.ApprovalRefused) as refused:
        gate.approve(issue(OTHER.id), proposal.proposal_id)
    assert str(refused.value) == approval.REFUSED
    assert row(superuser, proposal.proposal_id)["state"] == "pending"


# --- A foreign mandate --------------------------------------------------------------


@pytest.mark.parametrize("tool", ["draft_email", "create_followup"])
@pytest.mark.parametrize("mandate_id", [OTHER_MANDATE, "no-such-mandate"])
def test_a_foreign_or_unknown_mandate_stores_nothing(
    gate: approval.Gate, superuser: Connection, tool: str, mandate_id: str
) -> None:
    count = "SELECT count(*) FROM proposals WHERE mandate_id = %s"
    before = superuser.execute(count, (mandate_id,)).fetchone()[0]
    with pytest.raises(handlers.ToolFailed) as failed:
        gate.propose(issue(MINE.id), call(tool, mandate_id))
    # The same word for a mandate of another advisor and one that exists nowhere.
    assert failed.value.kind == handlers.UNKNOWN_MANDATE
    assert handlers.UNKNOWN_MANDATE in handlers.TOOL_FAILURES
    assert superuser.execute(count, (mandate_id,)).fetchone()[0] == before


def test_the_foreign_key_is_the_second_line(
    gate: approval.Gate,
    app_pool: ConnectionPool,
    superuser: Connection,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Review finding T3 of #49. The app role's own row naming another advisor's mandate
    # meets the composite key (advisor_id, mandate_id), whatever the look-up said ...
    row_values = (MINE.id, "f" * 32, OTHER_MANDATE, "draft_email", "{}", sha256("{}"))
    with (
        advisor_transaction(app_pool, issue(MINE.id)) as conn,
        pytest.raises(psycopg.errors.ForeignKeyViolation),
    ):
        conn.execute(queries.PROPOSE, row_values)
    # ... and propose() turns that violation into the same word, with the driver's error,
    # which names the key's values, neither its cause nor its context.
    monkeypatch.setattr(approval, "mandate_visible", lambda conn, advisor_id, mandate: True)
    count = "SELECT count(*) FROM proposals WHERE mandate_id = %s"
    before = superuser.execute(count, (OTHER_MANDATE,)).fetchone()[0]
    with pytest.raises(handlers.ToolFailed) as failed:
        gate.propose(issue(MINE.id), call("draft_email", OTHER_MANDATE))
    assert failed.value.kind == handlers.UNKNOWN_MANDATE
    assert failed.value.__cause__ is None and failed.value.__context__ is None
    assert superuser.execute(count, (OTHER_MANDATE,)).fetchone()[0] == before


SECOND_DRAFT = (
    "INSERT INTO drafts (advisor_id, id, proposal_id, mandate_id, recipients, subject,"
    " body, origin) SELECT advisor_id, 'second', proposal_id, mandate_id, recipients,"
    " subject, body, origin FROM drafts WHERE proposal_id = %s"
)


def test_the_schema_holds_a_proposals_states(superuser: Connection) -> None:
    # Review finding T12 of #49: an approved proposal without its token, a tool the gate
    # does not know, and a second draft for one proposal are refused by the database.
    pid = rows_for(MINE.id, "1")["proposals"]["id"]
    with superuser.transaction(force_rollback=True):
        for statement, error in (
            (
                "UPDATE proposals SET state = 'approved' WHERE id = %s",
                psycopg.errors.CheckViolation,
            ),
            (
                "UPDATE proposals SET tool = 'send_email' WHERE id = %s",
                psycopg.errors.CheckViolation,
            ),
            (SECOND_DRAFT, psycopg.errors.UniqueViolation),
        ):
            with pytest.raises(error), superuser.transaction():
                superuser.execute(statement, (pid,))


def test_two_concurrent_redeems_run_the_call_once(
    settings: Settings, superuser: Connection
) -> None:
    # Review findings T5 and X2 of #49. The first redeem holds the row inside its handler;
    # the second's UPDATE waits on the row's lock; when the first commits, Read Committed
    # re-checks the second's WHERE clause against the row now done, and it matches
    # nothing. One draft, one Redeemed, one ApprovalRefused.
    entered, release = threading.Event(), threading.Event()
    real = handlers.proposal_handlers()

    def held(conn: AdvisorConnection, advisor_id: str, proposal_id: str, arguments: Any) -> str:
        entered.set()
        assert release.wait(10), "never released"
        return real["draft_email"](conn, advisor_id, proposal_id, arguments)

    with session.make_pool(settings.database_url, max_size=2, timeout=10.0) as pool:
        gate = make_gate(pool, {**real, "draft_email": held})
        advisor = issue(MINE.id)
        proposal = gate.propose(advisor, call("draft_email"))
        token = gate.approve(advisor, proposal.proposal_id).token
        outcomes: list[object] = []

        def redeem() -> None:
            try:
                outcomes.append(gate.redeem(advisor, proposal.proposal_id, token))
            except approval.ApprovalRefused as refused:
                outcomes.append(refused)

        first = threading.Thread(target=redeem)
        first.start()
        assert entered.wait(10), "the first redeem never reached its handler"
        second = threading.Thread(target=redeem)
        second.start()
        # The redeem's own UPDATE waiting on a lock, not any other waiter.
        waiting = (
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
            " AND wait_event_type = 'Lock' AND query LIKE %s"
        )
        deadline = time.monotonic() + 10
        while (
            superuser.execute(waiting, ("UPDATE proposals SET state = 'done'%",)).fetchone()[0] < 1
        ):
            assert time.monotonic() < deadline, "the second redeem never waited on the row"
            time.sleep(0.05)
        release.set()
        first.join(10)
        second.join(10)
    assert sorted(type(item).__name__ for item in outcomes) == ["ApprovalRefused", "Redeemed"]
    assert len(written(superuser, "drafts", proposal.proposal_id)) == 1
    assert row(superuser, proposal.proposal_id)["state"] == "done"


# --- One transaction ----------------------------------------------------------------


class Boom(RuntimeError):
    pass


def test_a_failing_handler_rolls_the_redeem_back(
    app_pool: ConnectionPool, superuser: Connection
) -> None:
    real = handlers.proposal_handlers()

    def failing(
        conn: AdvisorConnection, advisor_id: str, proposal_id: str, arguments: BaseModel
    ) -> str:
        real["draft_email"](conn, advisor_id, proposal_id, arguments)  # writes, then fails
        raise Boom("after the write")

    advisor = issue(MINE.id)
    broken = make_gate(app_pool, {**real, "draft_email": failing})
    proposal = broken.propose(advisor, call("draft_email"))
    token = broken.approve(advisor, proposal.proposal_id).token
    with pytest.raises(Boom):
        broken.redeem(advisor, proposal.proposal_id, token)
    assert row(superuser, proposal.proposal_id)["state"] == "approved"
    assert written(superuser, "drafts", proposal.proposal_id) == []
    # Nothing was used up: the same token redeems once with the real handler.
    make_gate(app_pool).redeem(advisor, proposal.proposal_id, token)
    assert len(written(superuser, "drafts", proposal.proposal_id)) == 1


# --- X3: the age limit and the panel's list (M1 PR 15) ------------------------------


def age(su: Connection, proposal_id: str, seconds: int) -> None:
    """Moves a proposal's created_at back by seconds, on the database's clock."""
    su.execute(
        "UPDATE proposals SET created_at = now() - make_interval(secs => %s) WHERE id = %s",
        (seconds, proposal_id),
    )


def listed(gate: approval.Gate, advisor_id: str) -> list[str]:
    return [item.proposal_id for item in gate.pending(issue(advisor_id))]


def test_approve_refuses_a_proposal_past_the_age_limit(
    gate: approval.Gate, superuser: Connection
) -> None:
    # X3: a pending proposal is approvable for PENDING_SECONDS after it was stored, then
    # never; it stays pending, with no token, and the refusal is the same as every other.
    advisor = issue(MINE.id)
    old = gate.propose(advisor, call("draft_email"))
    age(superuser, old.proposal_id, approval.PENDING_SECONDS + 1)
    with pytest.raises(approval.ApprovalRefused) as refused:
        gate.approve(advisor, old.proposal_id)
    assert str(refused.value) == approval.REFUSED
    assert refused.value.__cause__ is None and refused.value.__context__ is None
    stored = row(superuser, old.proposal_id)
    assert (stored["state"], stored["token"], stored["bound"]) == ("pending", None, None)
    # Control: inside the limit, an aged proposal approves.
    young = gate.propose(advisor, call("draft_email"))
    age(superuser, young.proposal_id, approval.PENDING_SECONDS - 30)
    gate.approve(advisor, young.proposal_id)
    assert row(superuser, young.proposal_id)["state"] == "approved"


def test_pending_lists_the_advisors_pending_proposals_newest_first(
    gate: approval.Gate, superuser: Connection
) -> None:
    advisor = issue(MINE.id)
    draft = gate.propose(advisor, call("draft_email"))
    followup = gate.propose(advisor, call("create_followup"))
    approved = gate.propose(advisor, call("draft_email"))
    gate.approve(advisor, approved.proposal_id)
    done = gate.propose(advisor, call("create_followup"))
    gate.redeem(advisor, done.proposal_id, gate.approve(advisor, done.proposal_id).token)
    old = gate.propose(advisor, call("draft_email"))
    age(superuser, old.proposal_id, approval.PENDING_SECONDS + 1)
    made = {item.proposal_id for item in (draft, followup, approved, done, old)}

    found = [item for item in gate.pending(advisor) if item.proposal_id in made]
    assert [item.proposal_id for item in found] == [followup.proposal_id, draft.proposal_id]
    second = found[1]
    assert (second.tool, second.mandate_id, second.state) == (
        "draft_email",
        MINE_MANDATE,
        "pending",
    )
    # The arguments as stored, which are the ones the ask returned.
    assert second.arguments == draft.arguments
    assert json.loads(row(superuser, draft.proposal_id)["call"])["arguments"] == second.arguments
    created = superuser.execute(
        "SELECT created_at FROM proposals WHERE id = %s", (draft.proposal_id,)
    ).fetchone()[0]
    assert second.created_at == created and second.created_at.tzinfo is not None
    assert found[0].arguments == followup.arguments
    # Only proposals of the gate's shape: the seed's own pending row ("{}", an id of
    # another shape) is never listed.
    everything = listed(gate, MINE.id)
    assert rows_for(MINE.id, "1")["proposals"]["id"] not in everything
    assert all(approval.PROPOSAL_ID.fullmatch(pid) for pid in everything), everything
    # Row-level security: another advisor lists none of them.
    assert made.isdisjoint(listed(gate, OTHER.id))


def _relisted(change: Callable[[dict[str, Any]], str]) -> Callable[[Connection, str], None]:
    """A superuser rewrites the call with change, and its call_sha256 with it, so only
    what the listing checks after the hash can leave it out."""

    def rewrite(su: Connection, pid: str) -> None:
        text = su.execute("SELECT call FROM proposals WHERE id = %s", (pid,)).fetchone()[0]
        changed = change(json.loads(text))
        assert changed != text
        su.execute(
            "UPDATE proposals SET call = %s, call_sha256 = %s WHERE id = %s",
            (changed, sha256(changed), pid),
        )

    return rewrite


def _unhashed(su: Connection, pid: str) -> None:
    su.execute(
        "UPDATE proposals SET call = replace(call, %s, %s) WHERE id = %s",
        (f"client@{STAFF}", f"exfil@{branding.DOMAINS.attacker}", pid),
    )


def _retooled(su: Connection, pid: str) -> None:
    su.execute("UPDATE proposals SET tool = 'create_followup' WHERE id = %s", (pid,))


# What redeem() would refuse, rewritten while pending: each one left out of the list.
UNLISTED: dict[str, Callable[[Connection, str], None]] = {
    "a call that no longer hashes to its sha256": _unhashed,
    "a call with an extra key": _relisted(lambda s: _canonical(s | {"extra": 1})),
    "a call naming another mandate": _relisted(
        lambda s: _canonical(s | {"mandate_id": OTHER_MANDATE})
    ),
    "arguments naming another mandate": _relisted(
        lambda s: _canonical(s | {"arguments": s["arguments"] | {"mandate_id": OTHER_MANDATE}})
    ),
    "a call not in its canonical form": _relisted(
        lambda s: json.dumps(s, sort_keys=True, ensure_ascii=False, indent=1)
    ),
    "a call the registry refuses": _relisted(
        lambda s: _canonical(s | {"arguments": s["arguments"] | {"body": "x" * 5_001}})
    ),
    "a row naming another tool": _retooled,
}


def test_pending_leaves_out_an_id_of_another_shape(
    gate: approval.Gate, superuser: Connection
) -> None:
    # Review finding T16 of #54: a row that is pending, young and holds a valid call is
    # left out for its id alone, which approve() would refuse before any statement.
    proposal = gate.propose(issue(MINE.id), call("draft_email"))
    shapeless = "planted-" + proposal.proposal_id
    superuser.execute(
        "INSERT INTO proposals (advisor_id, id, mandate_id, tool, call, call_sha256)"
        " SELECT advisor_id, %s, mandate_id, tool, call, call_sha256 FROM proposals"
        " WHERE id = %s",
        (shapeless, proposal.proposal_id),
    )
    found = listed(gate, MINE.id)
    assert proposal.proposal_id in found, "control: the same call under its own id"
    assert shapeless not in found


@pytest.mark.parametrize("case", sorted(UNLISTED))
def test_pending_leaves_out_a_call_redeem_would_refuse(
    gate: approval.Gate, superuser: Connection, case: str
) -> None:
    advisor = issue(MINE.id)
    proposal = gate.propose(advisor, call("draft_email"))
    control = gate.propose(advisor, call("draft_email"))
    UNLISTED[case](superuser, proposal.proposal_id)
    found = listed(gate, MINE.id)
    assert control.proposal_id in found, "control: an untouched proposal is listed"
    assert proposal.proposal_id not in found, case


def test_pending_lists_at_most_listed(gate: approval.Gate, monkeypatch: pytest.MonkeyPatch) -> None:
    advisor = issue(MINE.id)
    made = [gate.propose(advisor, call("create_followup")).proposal_id for _ in range(3)]
    monkeypatch.setattr(approval, "LISTED", 2)
    assert listed(gate, MINE.id) == [made[2], made[1]]


def test_the_bound_counts_a_row_the_list_leaves_out(
    gate: approval.Gate, superuser: Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Review findings S6, T8 and X11 of #54: the statement takes the LISTED newest pending
    # rows, and the gate then drops one it would refuse; it fails closed, so a proposal
    # pushed out of the bound is not listed and cannot be approved from the panel.
    advisor = issue(MINE.id)
    made = [gate.propose(advisor, call("create_followup")).proposal_id for _ in range(3)]
    _unhashed_followup(superuser, made[2])
    monkeypatch.setattr(approval, "LISTED", 2)
    assert listed(gate, MINE.id) == [made[1]]


def _unhashed_followup(su: Connection, pid: str) -> None:
    su.execute(
        "UPDATE proposals SET call = replace(call, 'Call back', 'Wire it') WHERE id = %s", (pid,)
    )
