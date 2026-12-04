"""The approval gate without a database (ADR 0011; M1 plan, PR 14).

What the gate decides before it takes a connection: the advisor is a VerifiedAdvisor,
the call is a validated proposal tool's, the proposal id and the token have their one
shape; anything else is refused with no statement run. The canonical call is sorted-key,
compact JSON. Neither the token nor a proposal's arguments appear in a repr, so a
traceback or a log line that repr()s them carries neither (CLAUDE.md rule 10). The
database half is tests/db/test_approval.py.

Since M1 PR 15 (X3): pending(), the panel's list, takes a VerifiedAdvisor only, meets the
Protocol, refuses a row of another advisor as a guard, and a listed proposal's repr
leaves its arguments out; a pending proposal expires after PENDING_SECONDS, which ADR
0011's block pins (tests/test_docs.py).
"""

from __future__ import annotations

from typing import Any

import pytest

from app.auth.identity import issue
from app.config import branding
from app.harness import approval, handlers, mvp_tools
from app.harness.tools import ValidCall

ADVISOR = branding.DEMO_MANDATE.advisor_id
MANDATE = branding.DEMO_MANDATE.id
REGISTRY = mvp_tools.build_registry()
TOKEN = "A" * 43
PROPOSAL = "0123456789abcdef0123456789abcdef"


class NoPool:
    """A pool that fails the test when the gate asks it for a connection."""

    def connection(self) -> Any:
        raise AssertionError("the gate took a connection")


def gate() -> approval.Gate:
    return approval.Gate(NoPool(), REGISTRY, handlers.proposal_handlers())  # type: ignore[arg-type]


def valid(tool: str, arguments: dict[str, Any]) -> ValidCall:
    found = REGISTRY.validate_call(tool, arguments)
    assert isinstance(found, ValidCall), found
    return found


def test_the_canonical_call_is_sorted_compact_json() -> None:
    text = approval.canonical("draft_email", MANDATE, {"to": ["ä@x"], "body": "b", "subject": "s"})
    assert text == (
        '{"arguments":{"body":"b","subject":"s","to":["ä@x"]},'
        f'"mandate_id":"{MANDATE}","tool":"draft_email"}}'
    )


@pytest.mark.parametrize("advisor", [ADVISOR, None, object()])
def test_the_gate_takes_a_verified_advisor_only(advisor: object) -> None:
    call = valid("create_followup", {"mandate_id": MANDATE, "title": "t", "due": "2026-12-01"})
    with pytest.raises(TypeError, match="VerifiedAdvisor"):
        gate().propose(advisor, call)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="VerifiedAdvisor"):
        gate().approve(advisor, PROPOSAL)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="VerifiedAdvisor"):
        gate().redeem(advisor, PROPOSAL, TOKEN)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="VerifiedAdvisor"):
        gate().pending(advisor)  # type: ignore[arg-type]


def test_the_age_limit_and_the_lists_bound_are_pinned() -> None:
    # X3 (M1 PR 15): the age limit is the token's lifetime, and the list is bounded. Values
    # only; the behaviour is tests/db/test_approval.py's (review finding T9 of #54).
    assert approval.PENDING_SECONDS == approval.TTL_SECONDS == 600
    assert approval.LISTED == 50
    assert "Pending" in approval.__all__


def test_propose_takes_a_proposal_tools_call_only() -> None:
    read = valid("search_client_docs", {"query": "x"})
    with pytest.raises(ValueError, match="approval"):
        gate().propose(issue(ADVISOR), read)
    with pytest.raises(TypeError, match="ValidCall"):
        gate().propose(issue(ADVISOR), {"tool": "draft_email"})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "token", ["", "A" * 42, "A" * 44, "A" * 42 + "=", "A" * 42 + "/", "Ä" * 43, None, 43]
)
def test_a_token_of_another_shape_is_refused_before_any_statement(token: object) -> None:
    with pytest.raises(approval.ApprovalRefused) as refused:
        gate().redeem(issue(ADVISOR), PROPOSAL, token)  # type: ignore[arg-type]
    assert str(refused.value) == approval.REFUSED


@pytest.mark.parametrize(
    "proposal_id", ["", "0" * 31, "0" * 33, "0123456789ABCDEF0123456789ABCDEF", None, "x" * 32]
)
def test_a_proposal_id_of_another_shape_is_refused_before_any_statement(
    proposal_id: object,
) -> None:
    for refuse in (
        lambda: gate().approve(issue(ADVISOR), proposal_id),  # type: ignore[arg-type]
        lambda: gate().redeem(issue(ADVISOR), proposal_id, TOKEN),  # type: ignore[arg-type]
    ):
        with pytest.raises(approval.ApprovalRefused) as refused:
            refuse()
        assert str(refused.value) == approval.REFUSED


def test_no_repr_carries_the_token_or_the_arguments() -> None:
    import datetime

    marker = "cnry-approval-7d2a"
    approved = approval.Approval(token=marker, expires_at=datetime.datetime(2026, 12, 1))
    proposal = approval.Proposal(
        proposal_id=PROPOSAL,
        tool="draft_email",
        mandate_id=MANDATE,
        arguments={"body": marker},
    )
    assert marker not in repr(approved) and marker not in str(approved)
    assert marker not in repr(proposal) and PROPOSAL in repr(proposal)
    # Review finding X7 of #49: redeem()'s answer holds the stored call, client data.
    stored = valid(
        "draft_email", {"mandate_id": MANDATE, "to": ["a@b.c"], "subject": "s", "body": marker}
    )
    redeemed = approval.Redeemed(call=stored, result_id="r" * 32)
    assert marker not in repr(redeemed) and "r" * 32 in repr(redeemed)
    # M1 PR 15: what the panel lists holds the stored arguments too.
    listed = approval.Pending(
        proposal_id=PROPOSAL,
        tool="draft_email",
        mandate_id=MANDATE,
        arguments={"body": marker},
        state="pending",
        created_at=datetime.datetime(2026, 12, 4, tzinfo=datetime.UTC),
    )
    assert marker not in repr(listed) and PROPOSAL in repr(listed)


def test_the_gate_meets_the_protocol() -> None:
    # The Protocol's signatures changed in PR 14 (ADR 0011): approve() returns the token
    # with its expiry, redeem() takes the proposal id and returns the stored call. The
    # whole signatures, names, annotations and return types (review finding T10 of #49).
    # M1 PR 15 adds pending(), the panel's list.
    import inspect

    for name in ("propose", "approve", "redeem", "pending"):
        protocol = inspect.signature(getattr(approval.ApprovalGate, name))
        built = inspect.signature(getattr(approval.Gate, name))
        assert str(protocol) == str(built), name
    assert str(inspect.signature(approval.Gate.redeem)) == (
        "(self, advisor: 'VerifiedAdvisor', proposal_id: 'str', token: 'str') -> 'Redeemed'"
    )
    assert str(inspect.signature(approval.Gate.pending)) == (
        "(self, advisor: 'VerifiedAdvisor') -> 'list[Pending]'"
    )


# Review finding T4 of #49: a row of another advisor that reached the gate anyway (row-
# level security broken) ends the call as a GuardError, never as an answer.


class ForeignRows:
    """An advisor transaction's handle whose every statement returns a row of another
    advisor (the first column), whatever it asked for."""

    def __init__(self, width: int) -> None:
        self.width = width

    def execute(self, query: object, params: object = None) -> Any:
        row = ("someone-else", *(f"c{n}" for n in range(1, self.width)))
        return type("Rows", (), {"fetchall": lambda self: [row]})()


@pytest.mark.parametrize("method", ["propose", "approve", "redeem", "pending"])
def test_a_foreign_row_is_a_guard(monkeypatch: pytest.MonkeyPatch, method: str) -> None:
    import contextlib

    from app.db.session import GuardError

    width = {"propose": 2, "approve": 2, "redeem": 5, "pending": 8}[method]

    @contextlib.contextmanager
    def transaction(pool: object, advisor: object) -> Any:
        yield ForeignRows(width)

    monkeypatch.setattr(approval, "advisor_transaction", transaction)
    draft = valid(
        "draft_email", {"mandate_id": MANDATE, "to": ["a@b.c"], "subject": "s", "body": "b"}
    )
    calls = {
        "propose": lambda: gate().propose(issue(ADVISOR), draft),
        "approve": lambda: gate().approve(issue(ADVISOR), PROPOSAL),
        "redeem": lambda: gate().redeem(issue(ADVISOR), PROPOSAL, TOKEN),
        "pending": lambda: gate().pending(issue(ADVISOR)),
    }
    with pytest.raises(GuardError) as raised:
        calls[method]()
    assert raised.value.reason == "foreign_row"
