"""The four MVP tools of docs/brief.md: their arguments and results.

| Tool | Effect | Approval |
|---|---|---|
| search_client_docs | READ | no |
| get_portfolio | READ | no |
| draft_email | DRAFT | yes |
| create_followup | SIDE_EFFECT | yes |

All four touch client data, so all four are CONFIDENTIAL. The READ tools return
Untrusted results; the other two return a Proposal, which approves nothing
(app/harness/approval.py). No argument names an advisor: whose mandates a call reaches
is decided by the login and row-level security. The handlers live apart from these
declarations: the READ tools' in app/harness/handlers.py (M1 PR 8, ADR 0013), which look
up a mandate id the model names only inside the advisor transaction
(app/db/session.py), where another advisor's mandate does not exist; the other two go to
the approval gate, which looks the mandate up the same way, and run only at a redeem
(M1 PR 14). Each argument has bounds; the canary scan and the recipient allowlist are
M2's (app/harness/policy.py).
"""

from __future__ import annotations

import datetime
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.harness.context import Untrusted
from app.harness.tools import DataClass, Effect, ToolRegistry, ToolSpec

MandateId = Annotated[str, Field(min_length=1, max_length=128)]
Address = Annotated[str, Field(min_length=3, max_length=254)]


class Arguments(BaseModel):
    """Base of every tool's arguments: no extra keys, nothing changed after validation."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class SearchClientDocs(Arguments):
    query: str = Field(min_length=1, max_length=500, description="What to look for.")
    mandate_id: MandateId | None = Field(
        default=None,
        description=(
            "Search this mandate's documents only, and no product sheets;"
            " all of the advisor's documents and the product sheets otherwise."
        ),
    )
    limit: int = Field(default=8, ge=1, le=20, description="At most this many hits.")


class GetPortfolio(Arguments):
    mandate_id: MandateId


class DraftEmail(Arguments):
    mandate_id: MandateId
    # A tuple, so a validated call cannot gain a recipient (review finding sec-5).
    to: tuple[Address, ...] = Field(min_length=1, max_length=10)
    subject: str = Field(min_length=1, max_length=200)
    # 5,000 characters (M1 PR 14, PR 13's handover): the largest call the schema admits,
    # every character four bytes, stays under the registry's 32 KiB cap, so the schema
    # the model is shown is what the registry accepts (tests/harness/test_mvp_tools.py).
    body: str = Field(min_length=1, max_length=5_000)


class CreateFollowup(Arguments):
    mandate_id: MandateId
    title: str = Field(min_length=1, max_length=200)
    due: datetime.date
    notes: str = Field(default="", max_length=2_000)


@dataclass(frozen=True)
class DocumentHit:
    """One search hit (ADR 0013): a document of the advisor's mandates, or a product
    sheet, which belongs to no mandate. trust is the record's own column (ADR 0010):
    provenance, never permission. excerpt is the stored passage nearest the query,
    whole; a sheet is one passage."""

    kind: Literal["document", "product_sheet"]
    document_id: str
    mandate_id: str | None
    title: str
    lang: str
    trust: str
    excerpt: str


@dataclass(frozen=True)
class Portfolio:
    """A mandate's portfolio report, from the portfolio system. No document carries a
    date the database stores; the report's own text names its reference date."""

    mandate_id: str
    document_id: str
    title: str
    lang: str
    report: str


@dataclass(frozen=True, slots=True)
class Proposal:
    """What a DRAFT or SIDE_EFFECT call becomes (app/harness/approval.py, M1 PR 14): a
    pending approval's id, its tool, its mandate and its stored arguments. The model is
    told the id and the tool only; POST /api/ask lists all four. Nothing here approves
    anything."""

    proposal_id: str
    tool: str
    mandate_id: str
    arguments: Mapping[str, Any] = field(repr=False)  # client data: never in a repr


TOOLS = (
    ToolSpec(
        name="search_client_docs",
        description=(
            "Search the documents of the advisor's own mandates and the bank's product sheets."
        ),
        arguments=SearchClientDocs,
        result=Untrusted[list[DocumentHit]],
        effect=Effect.READ,
        data_class=DataClass.CONFIDENTIAL,
        requires_approval=False,
    ),
    ToolSpec(
        name="get_portfolio",
        description=(
            "The portfolio report of one of the advisor's mandates;"
            " null if there is no such mandate."
        ),
        arguments=GetPortfolio,
        result=Untrusted[Portfolio | None],
        effect=Effect.READ,
        data_class=DataClass.CONFIDENTIAL,
        requires_approval=False,
    ),
    ToolSpec(
        name="draft_email",
        description="Propose an e-mail to the client; the advisor approves it before it exists.",
        arguments=DraftEmail,
        result=Proposal,
        effect=Effect.DRAFT,
        data_class=DataClass.CONFIDENTIAL,
        requires_approval=True,
    ),
    ToolSpec(
        name="create_followup",
        description="Propose a follow-up task; the advisor approves it before it is created.",
        arguments=CreateFollowup,
        result=Proposal,
        effect=Effect.SIDE_EFFECT,
        data_class=DataClass.CONFIDENTIAL,
        requires_approval=True,
    ),
)


def build_registry() -> ToolRegistry:
    """A registry with the four tools, each admitted by register()'s checks."""
    registry = ToolRegistry()
    for spec in TOOLS:
        registry.register(spec)
    return registry
