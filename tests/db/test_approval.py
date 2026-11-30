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

The gate runs on the app's pool, so every statement meets the app role's grants and the
policies. The rows hang off the seed's mandates (tests/db/seed_rows.py), whose cleanup
removes them with the seed.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from typing import Any

import pytest
from dbtools import Connection
from psycopg import sql
from psycopg_pool import ConnectionPool
from pydantic import BaseModel
from seed_rows import MINE, OTHER, rows_for

from app.auth.identity import issue
from app.config import branding
from app.db import names
from app.db.session import AdvisorConnection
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


REFUSALS: dict[str, Callable[..., tuple]] = {
    "a second redeem": _second_redeem,
    "an expired token": _expired,
    "a wrong token": _wrong_token,
    "a token of another shape": _shapeless_token,
    "an unknown proposal": _unknown_proposal,
    "another advisor's proposal": _other_advisor,
    "a call changed after approval": _changed_call,
    "a call and its hash changed after approval": _changed_call_and_hash,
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
