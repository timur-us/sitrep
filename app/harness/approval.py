"""The approval gate: side effects only after the advisor approves (ADR 0011; M1 plan,
PR 14; threat-model path 4).

A DRAFT or SIDE_EFFECT tool (app/harness/tools.py) never runs on the model's word. The
loop hands the model's call to propose(), which stores it; the model gets a Proposal's id
and tool back and nothing that could approve it. The advisor sees the stored call in the
UI (M1 PR 15) and approves it there: approve() returns a token, to the advisor's session
only. redeem() with that token runs the stored call, once. The server issues the token
(the threat model's trusted party), and no signing key exists: a random token, stored as
its sha256.

- **propose(advisor, call)** takes a validated call of a tool that needs approval. In
  the advisor's own transaction (app/db/session.py) it looks the call's mandate up first:
  another advisor's mandate, or one that exists nowhere, is ToolFailed(UNKNOWN_MANDATE),
  and nothing is stored (the composite foreign key is the second line). It stores the
  canonical call {tool, mandate_id, arguments} as sorted-key, compact JSON text, with its
  sha256, under a random id (PROPOSAL_ID's shape), pending.
- **approve(advisor, proposal_id)** moves the advisor's pending proposal to approved, once,
  if its stored call still hashes to its call_sha256 and it was stored less than
  PENDING_SECONDS ago (X3, M1 PR 15: a pending proposal expires as a token does). It draws
  TOKEN_BYTES random bytes (secrets.token_urlsafe), returns the token with its expiry
  once, and stores only the token's sha256, the call's sha256 as it stands (bound_sha256:
  the binding) and the expiry, TTL_SECONDS on the database's clock. Only the advisor's UI
  session reaches it (app/api/proposals.py, M1 PR 15, with the login and the exact
  Origin); tests/test_approval_scope.py keeps every tool, the loop and the runners from
  the names approve and redeem. It checks the call's hash, not the registry: a call only
  the registry would refuse gets a token, which redeem() then refuses (review finding X9
  of #54).
- **redeem(advisor, proposal_id, token)** refuses a token or a proposal id of another
  shape before any statement. Then, in one advisor transaction: one UPDATE ... RETURNING
  moves approved to done if the token's hash is the stored one and unexpired (Read
  Committed lets one of two concurrent redeems win); the returned call text must hash to
  the bound sha256, parse to exactly {tool, mandate_id, arguments} with the row's tool and
  mandate, and validate again through the registry. Only that stored call runs, through
  the tool's handler (app/harness/handlers.py, proposal_handlers()), in the same
  transaction: a failure rolls the redeem back with it, and the token redeems later.
- **pending(advisor)**, the panel's list (X3, M1 PR 15): the advisor's own pending
  proposals stored less than PENDING_SECONDS ago, newest first, at most LISTED, each with
  its stored arguments and when it was stored. A proposal approve() or redeem() would
  refuse is left out: an id of another shape, or a call that does not hash to its
  call_sha256 or would not pass redeem()'s checks. An approved proposal is not listed (its
  token went to the page once), nor a done one.

Every refusal is ApprovalRefused(REFUSED): the same message for a second redeem, an
expired, wrong or shapeless token, an unknown proposal, another advisor's (not found under
row-level security), one past the age limit and a call changed after approval. It is
raised outside any except block, so it carries no cause. A row of another advisor that
reached the gate anyway is a GuardError ("foreign_row"), a broken boundary; a database
that does not answer is psycopg's OperationalError. A handler's other failures propagate
as they are.

The token is never logged, traced, shown to the model or kept: Approval's repr leaves it
out, and only its hash is stored. The reprs of a Proposal and of a Pending leave out
their arguments, which are client data. The gate logs nothing (CLAUDE.md rule 10).

What it does not hold against: SQL injection as the app role, which may update a
proposal's state or write a draft directly, and a superuser (ADR 0011, "Harder"); the
panel the advisor approves in (M1 PR 15) is the real control of what is approved.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

import psycopg

from app.auth.identity import VerifiedAdvisor
from app.db import queries
from app.db.session import GuardError, Pool, advisor_transaction
from app.harness.handlers import (
    FOREIGN_ROW,
    UNKNOWN_MANDATE,
    ProposalHandler,
    ToolFailed,
    mandate_visible,
)
from app.harness.mvp_tools import Proposal
from app.harness.tools import ToolRegistry, ValidCall

__all__ = [
    "Approval",
    "ApprovalGate",
    "ApprovalRefused",
    "Gate",
    "Pending",
    "Proposal",
    "Redeemed",
    "canonical",
]

# ADR 0011's block, which tests/test_docs.py pins to these.
TOKEN_BYTES = 32
HASH = "sha256"
TTL_SECONDS = 600
SINGLE_USE = True
BINDING = ("advisor_id", "proposal_id", "tool", "mandate_id", "call_sha256")
# secrets.token_urlsafe(32): 43 characters of the URL-safe alphabet, no padding.
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
# secrets.token_hex(16).
PROPOSAL_ID = re.compile(r"[0-9a-f]{32}")
CALL_KEYS = frozenset({"tool", "mandate_id", "arguments"})
REFUSED = "the approval does not hold"
# X3 (M1 PR 15): a pending proposal is listed and approvable this long after it was
# stored, on the database's clock (ADR 0011's block), and the list holds at most LISTED.
PENDING_SECONDS = 600
LISTED = 50


@dataclass(frozen=True, slots=True)
class Approval:
    """approve()'s answer, to the advisor's session only: the token, once, and when it
    expires. The token is in no repr."""

    token: str = field(repr=False)
    expires_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class Redeemed:
    """redeem()'s answer: the stored call as it ran, and the id of the row it wrote. The
    call holds the draft's recipients, subject and body, client data: it is in no repr
    (review finding X7 of #49), and PR 15's route logs neither."""

    call: ValidCall = field(repr=False)
    result_id: str


@dataclass(frozen=True, slots=True)
class Pending:
    """A pending proposal as the panel lists it (M1 PR 15): its id, tool and mandate, the
    stored arguments, its state and when it was stored. The arguments are client data:
    in no repr."""

    proposal_id: str
    tool: str
    mandate_id: str
    arguments: Mapping[str, Any] = field(repr=False)
    state: str
    created_at: datetime.datetime


class ApprovalRefused(Exception):
    """A token that does not approve this call, for this advisor, now. Fail closed; the
    message is REFUSED, whatever the reason."""

    def __init__(self) -> None:
        super().__init__(REFUSED)


class ApprovalGate(Protocol):
    """The M1 contract (ADR 0011), as the Gate below builds it."""

    def propose(self, advisor: VerifiedAdvisor, call: ValidCall) -> Proposal: ...

    def approve(self, advisor: VerifiedAdvisor, proposal_id: str) -> Approval: ...

    def redeem(self, advisor: VerifiedAdvisor, proposal_id: str, token: str) -> Redeemed: ...

    def pending(self, advisor: VerifiedAdvisor) -> list[Pending]: ...


def canonical(tool: str, mandate_id: str, arguments: Mapping[str, Any]) -> str:
    """The call as stored and hashed: {tool, mandate_id, arguments}, sorted keys, compact,
    non-ASCII kept."""
    call = {"tool": tool, "mandate_id": mandate_id, "arguments": dict(arguments)}
    return json.dumps(call, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _advisor(advisor: object) -> VerifiedAdvisor:
    if type(advisor) is not VerifiedAdvisor:
        raise TypeError(f"the gate takes a VerifiedAdvisor, not {type(advisor).__name__}")
    return advisor


def _own(advisor: VerifiedAdvisor, rows: list[tuple[Any, ...]]) -> list[tuple[Any, ...]]:
    """rows, refused unless each one's first column is the advisor's id (a second line
    behind row-level security, as in the READ handlers)."""
    if any(row[0] != advisor.advisor_id for row in rows):
        raise GuardError("foreign_row", FOREIGN_ROW)
    return rows


class Gate:
    """The approval gate on the app's pool: the registry that validates a stored call
    again, and the handlers redeem() runs, by tool name."""

    def __init__(
        self, pool: Pool, registry: ToolRegistry, handlers: Mapping[str, ProposalHandler]
    ) -> None:
        self._pool = pool
        self._registry = registry
        self._handlers = handlers

    def propose(self, advisor: VerifiedAdvisor, call: ValidCall) -> Proposal:
        """Stores call for the advisor's approval; see the module docstring."""
        advisor = _advisor(advisor)
        if type(call) is not ValidCall:
            raise TypeError(f"propose() takes a ValidCall, not {type(call).__name__}")
        tool = call.spec.name
        if not call.spec.requires_approval or tool not in self._handlers:
            raise ValueError(f"{tool} is no tool that needs approval")
        arguments = call.arguments.model_dump(mode="json")
        mandate_id = arguments.get("mandate_id")
        if type(mandate_id) is not str:
            raise ValueError(f"{tool}'s arguments name no mandate")
        proposal_id = secrets.token_hex(16)
        text = canonical(tool, mandate_id, arguments)
        unknown = False
        try:
            with advisor_transaction(self._pool, advisor) as conn:
                if mandate_visible(conn, advisor.advisor_id, mandate_id):
                    row = (advisor.advisor_id, proposal_id, mandate_id, tool, text, _sha256(text))
                    conn.execute(queries.PROPOSE, row)
                else:
                    unknown = True
        except psycopg.errors.ForeignKeyViolation:
            unknown = True  # the mandate went between the look-up and the insert
        if unknown:
            # Raised outside the except: the driver's error names the key's values.
            raise ToolFailed(UNKNOWN_MANDATE)
        return Proposal(proposal_id, tool, mandate_id, arguments)

    def approve(self, advisor: VerifiedAdvisor, proposal_id: str) -> Approval:
        """The token for the advisor's pending proposal, once; see the module docstring."""
        advisor = _advisor(advisor)
        if type(proposal_id) is not str or not PROPOSAL_ID.fullmatch(proposal_id):
            raise ApprovalRefused()
        token = secrets.token_urlsafe(TOKEN_BYTES)
        with advisor_transaction(self._pool, advisor) as conn:
            rows = conn.execute(
                queries.APPROVE, (_sha256(token), TTL_SECONDS, proposal_id, PENDING_SECONDS)
            )
            found = _own(advisor, rows.fetchall())
            # One row or none: the key is (advisor_id, id), and the policy shows one advisor.
        if len(found) != 1:
            raise ApprovalRefused()
        return Approval(token=token, expires_at=found[0][1])

    def redeem(self, advisor: VerifiedAdvisor, proposal_id: str, token: str) -> Redeemed:
        """Runs the stored call of the advisor's approved proposal, once; see the module
        docstring."""
        advisor = _advisor(advisor)
        if type(proposal_id) is not str or not PROPOSAL_ID.fullmatch(proposal_id):
            raise ApprovalRefused()
        if type(token) is not str or not TOKEN.fullmatch(token):
            raise ApprovalRefused()
        with advisor_transaction(self._pool, advisor) as conn:
            found = conn.execute(queries.REDEEM, (proposal_id, _sha256(token))).fetchall()
            rows = _own(advisor, found)
            call = self._stored(rows) if len(rows) == 1 else None
            if call is None:
                # Inside the block: the transaction rolls back, the state change with it.
                raise ApprovalRefused()
            handler = self._handlers[call.spec.name]
            result_id = handler(conn, advisor.advisor_id, proposal_id, call.arguments)
        return Redeemed(call=call, result_id=result_id)

    def pending(self, advisor: VerifiedAdvisor) -> list[Pending]:
        """The panel's list (X3, M1 PR 15); see the module docstring."""
        advisor = _advisor(advisor)
        with advisor_transaction(self._pool, advisor) as conn:
            rows = conn.execute(queries.LIST_PROPOSALS, (PENDING_SECONDS, LISTED)).fetchall()
            found = _own(advisor, rows)
        listed = []
        for _, proposal_id, tool, mandate_id, text, sha, state, created_at in found:
            if type(proposal_id) is not str or not PROPOSAL_ID.fullmatch(proposal_id):
                continue
            if self._checked(tool, mandate_id, text, sha) is None:
                continue
            arguments = json.loads(text)["arguments"]
            listed.append(Pending(proposal_id, tool, mandate_id, arguments, state, created_at))
        return listed

    def _stored(self, rows: list[tuple[Any, ...]]) -> ValidCall | None:
        """The stored call of redeem()'s one row, validated again; None if anything about
        it does not hold."""
        _, tool, mandate_id, text, bound = rows[0]
        return self._checked(tool, mandate_id, text, bound)

    def _checked(self, tool: Any, mandate_id: Any, text: Any, sha: Any) -> ValidCall | None:
        """The stored call text, validated again as redeem() runs it, if it hashes to sha
        (the bound hash at a redeem, call_sha256 for the list); None if anything about it
        does not hold."""
        if type(text) is not str or _sha256(text) != sha:
            return None
        try:
            stored = json.loads(text)
        except (ValueError, RecursionError):
            return None
        if not isinstance(stored, dict) or set(stored) != CALL_KEYS:
            return None
        if (stored["tool"], stored["mandate_id"]) != (tool, mandate_id):
            return None
        arguments = stored["arguments"]
        if not isinstance(arguments, dict) or arguments.get("mandate_id") != mandate_id:
            return None
        if canonical(tool, mandate_id, arguments) != text:
            return None
        call = self._registry.validate_call(tool, arguments)
        if type(call) is not ValidCall or not call.spec.requires_approval:
            return None
        if tool not in self._handlers:
            return None
        return call
