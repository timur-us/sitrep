"""The four MVP tools are declared as docs/brief.md says (plan PR 6).

search_client_docs and get_portfolio read; draft_email drafts and create_followup has a
side effect, and both need the advisor's approval. The brief does not fix data classes;
all four touch client data, so all four are declared CONFIDENTIAL. The READ tools'
handlers are app/harness/handlers.py's (M1 PR 8), tested in tests/harness/test_handlers.py
and tests/db/test_retrieval.py; the other two are M1 PR 14's.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Literal, get_args, get_origin, get_type_hints

import pytest
from pydantic import ValidationError

from app.harness import mvp_tools
from app.harness.context import Untrusted
from app.harness.tools import (
    DataClass,
    Effect,
    RegistrationError,
    RejectedCall,
    ToolRegistry,
    ValidCall,
)

# The plan's identity terms, written out here rather than taken from app/harness/tools.py,
# so this check does not depend on the matcher it backs up.
IDENTITY = re.compile(
    r"advisor|user|principal|tenant|owner|identity|role|on_?behalf|berater|benutzer|mitarbeiter",
    re.IGNORECASE,
)

DECLARED = {
    "search_client_docs": (Effect.READ, False),
    "get_portfolio": (Effect.READ, False),
    "draft_email": (Effect.DRAFT, True),
    "create_followup": (Effect.SIDE_EFFECT, True),
}


def test_mvp_tool_declarations() -> None:
    registry = mvp_tools.build_registry()
    assert registry.names() == tuple(DECLARED)
    declared = {
        name: (registry.spec(name).effect, registry.spec(name).requires_approval)
        for name in registry.names()
    }
    assert declared == DECLARED


def test_mvp_data_classes() -> None:
    registry = mvp_tools.build_registry()
    classes = {name: registry.spec(name).data_class for name in registry.names()}
    assert classes == dict.fromkeys(DECLARED, DataClass.CONFIDENTIAL)


@pytest.mark.parametrize("name", ["search_client_docs", "get_portfolio"])
def test_mvp_read_tools_return_untrusted(name: str) -> None:
    result = mvp_tools.build_registry().spec(name).result
    assert get_origin(result) is Untrusted and get_args(result), result


def test_the_read_results_carry_kind_and_trust_and_no_date() -> None:
    # M1 PR 8 (ADR 0013): a hit is a document or a product sheet, a sheet has no mandate,
    # and trust comes from the record's table (PR 7, sec-7). No document carries a date
    # the database stores, so the portfolio has none apart from its own text.
    hit = dataclasses.fields(mvp_tools.DocumentHit)
    assert [field.name for field in hit] == [
        "kind",
        "document_id",
        "mandate_id",
        "title",
        "lang",
        "trust",
        "excerpt",
    ]
    hints = get_type_hints(mvp_tools.DocumentHit)
    assert hints["kind"] == Literal["document", "product_sheet"]
    assert hints["mandate_id"] == str | None
    portfolio = dataclasses.fields(mvp_tools.Portfolio)
    assert [field.name for field in portfolio] == [
        "mandate_id",
        "document_id",
        "title",
        "lang",
        "report",
    ]
    registry = mvp_tools.build_registry()
    assert registry.spec("get_portfolio").result == Untrusted[mvp_tools.Portfolio | None]
    assert registry.spec("search_client_docs").result == Untrusted[list[mvp_tools.DocumentHit]]


def test_the_read_tools_say_what_their_handlers_do() -> None:
    registry = mvp_tools.build_registry()
    assert "product sheets" in registry.spec("search_client_docs").description
    mandate = registry.schema("search_client_docs")["properties"]["mandate_id"]
    assert "no product sheets" in mandate["description"], mandate
    portfolio = registry.spec("get_portfolio").description
    assert "latest" not in portfolio and "null" in portfolio, portfolio


def property_names(node: object) -> list[str]:
    """Every property name anywhere in a JSON schema."""
    found = []
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            found += list(item.get("properties", {}))
            stack += list(item.values())
        elif isinstance(item, list):
            stack += item
    return found


@pytest.mark.parametrize("name", list(DECLARED))
def test_mvp_schemas_carry_no_identity(name: str) -> None:
    schema = mvp_tools.build_registry().schema(name)
    names = property_names(schema)
    assert names, f"{name}: no properties found"
    assert [n for n in names if IDENTITY.search(n.replace("-", "_"))] == []
    assert "mandate_id" in names, names


def test_mvp_tools_go_through_the_checks() -> None:
    # build_registry() registers through register(): a second registration is refused.
    registry = mvp_tools.build_registry()
    with pytest.raises(RegistrationError):
        registry.register(mvp_tools.TOOLS[0])
    fresh = ToolRegistry()
    for spec in mvp_tools.TOOLS:
        fresh.register(spec)
    assert fresh.names() == registry.names()


# Review findings of PR 6 (test-8, test-15, sec-5).


def test_build_registry_calls_register_for_each_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    # test-8: the duplicate check above would pass even if build_registry() wrote the
    # specs in directly; a spy on register() shows each tool went through the checks.
    seen = []
    real = ToolRegistry.register

    def spy(self: ToolRegistry, spec: object) -> None:
        seen.append(spec.name)  # type: ignore[attr-defined]
        real(self, spec)  # type: ignore[arg-type]

    monkeypatch.setattr(ToolRegistry, "register", spy)
    registry = mvp_tools.build_registry()
    assert seen == list(DECLARED) == list(registry.names())
    assert all(ToolRegistry().problems(spec) == [] for spec in mvp_tools.TOOLS)


DRAFT = {"mandate_id": "m-1", "to": ["client@example.org"], "subject": "Call", "body": "Hello"}
FOLLOWUP = {"mandate_id": "m-1", "title": "Send the report", "due": "2026-11-20"}
CONTROLS = {
    "search_client_docs": {"query": "x"},
    "get_portfolio": {"mandate_id": "m-1"},
    "draft_email": DRAFT,
    "create_followup": FOLLOWUP,
}


@pytest.mark.parametrize(
    ("tool", "arguments", "kind"),
    [
        ("search_client_docs", {"query": "x", "limit": 21}, "less_than_equal"),
        ("search_client_docs", {"query": "x", "limit": 0}, "greater_than_equal"),
        ("search_client_docs", {"query": ""}, "string_too_short"),
        ("search_client_docs", {"query": "x" * 501}, "string_too_long"),
        ("get_portfolio", {"mandate_id": "x" * 129}, "string_too_long"),
        ("get_portfolio", {}, "missing"),
        ("draft_email", DRAFT | {"to": []}, "too_short"),
        ("draft_email", DRAFT | {"to": ["c@example.org"] * 11}, "too_long"),
        ("draft_email", DRAFT | {"to": ["c"]}, "string_too_short"),
        ("draft_email", DRAFT | {"body": "x" * 5_001}, "string_too_long"),
        ("create_followup", FOLLOWUP | {"due": "next week"}, "date_from_datetime_parsing"),
        ("create_followup", FOLLOWUP | {"notes": "x" * 2_001}, "string_too_long"),
    ],
    ids=lambda value: value if isinstance(value, str) and len(value) < 30 else "",
)
def test_mvp_arguments_are_bounded(tool: str, arguments: dict[str, object], kind: str) -> None:
    # test-15
    registry = mvp_tools.build_registry()
    control = registry.validate_call(tool, CONTROLS[tool])
    assert isinstance(control, ValidCall), f"{tool}: the control call is rejected: {control}"
    outcome = registry.validate_call(tool, arguments)
    assert isinstance(outcome, RejectedCall), f"{tool} accepted {arguments}"
    assert kind in [error.type for error in outcome.errors], outcome.errors


# Four bytes in UTF-8, and no control character: the widest a character gets as JSON.
WIDE = "\U0001d538"


def longest(tool: str) -> dict[str, object]:
    """The largest arguments tool's schema admits: every text at its maxLength, of WIDE,
    and every list at its maxItems."""
    schema = mvp_tools.build_registry().schema(tool)["properties"]

    def text(name: str) -> str:
        return WIDE * schema[name]["maxLength"]

    if tool == "draft_email":
        to = schema["to"]
        recipients = [WIDE * to["items"]["maxLength"]] * to["maxItems"]
        return {"mandate_id": text("mandate_id"), "to": recipients} | {
            name: text(name) for name in ("subject", "body")
        }
    notes = schema["notes"]
    return {
        "mandate_id": text("mandate_id"),
        "title": text("title"),
        "due": "2026-12-31",
        "notes": WIDE * notes["maxLength"],
    }


@pytest.mark.parametrize("tool", ["draft_email", "create_followup"])
def test_every_schema_valid_proposal_fits_the_size_cap(tool: str) -> None:
    # PR 13's handover, decided in PR 14: the schema the model is shown is what the
    # registry accepts. With a body of 20,000 characters a valid draft could pass 32 KiB
    # as JSON and meet `too_large`; at 5,000 the largest one fits.
    arguments = longest(tool)
    outcome = mvp_tools.build_registry().validate_call(tool, arguments)
    assert isinstance(outcome, ValidCall), [error.type for error in outcome.errors]
    one_more = dict(arguments)
    field = "body" if tool == "draft_email" else "notes"
    one_more[field] = str(one_more[field]) + WIDE
    refused = mvp_tools.build_registry().validate_call(tool, one_more)
    assert isinstance(refused, RejectedCall)
    assert [error.type for error in refused.errors] == ["string_too_long"]


def test_validated_arguments_cannot_change() -> None:
    # test-15 / sec-5: a proposed call is what the advisor approves; nothing changes it
    # after validation, not even a recipient appended to the list.
    outcome = mvp_tools.build_registry().validate_call("draft_email", DRAFT)
    assert isinstance(outcome, ValidCall), outcome
    arguments = outcome.arguments
    with pytest.raises(ValidationError):
        arguments.subject = "Other"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        arguments.to.append("someone@example.org")  # type: ignore[attr-defined]
    assert arguments.to == ("client@example.org",)  # type: ignore[attr-defined]
