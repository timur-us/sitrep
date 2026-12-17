"""The recording format and the stale check (M1 PR 16, ADR 0014); format 2, with the
guard's reason as each sample's cause (M1 PR 17a-1)."""

from __future__ import annotations

import copy
import datetime
from decimal import Decimal
from typing import Any

import pytest
from opentelemetry.sdk.trace import ReadableSpan
from recorded_runs import DEMO_NOTE, SEARCH, TODAY, hits, proposed, recording, sample

from app.config.corpus import MANIFEST_SHA256
from app.config.settings import DEFAULT_MODEL
from app.db.session import GUARD_REASONS
from app.harness import grounding, loop
from app.harness.context import Provenance, Untrusted, wrap
from app.harness.prompt import PROMPT_SHA256, PROMPT_VERSION, system_prompt
from app.observability import tracing
from app.runners import live, transcript


def good() -> dict[str, Any]:
    return recording("a", [sample("Fine.", [hits((DEMO_NOTE, "note"))]) for _ in range(2)])


def test_a_planted_recording_is_well_formed() -> None:
    assert transcript.check(good(), "a", 2) == []


def test_current_names_what_the_app_runs_on() -> None:
    assert transcript.current() == {
        "prompt_version": PROMPT_VERSION,
        "prompt_sha256": PROMPT_SHA256,
        "tools_sha256": transcript.tools_sha256(loop.tool_definitions()),
        "corpus_sha256": MANIFEST_SHA256,
        "model": DEFAULT_MODEL,
    }
    # The tools hash is the definitions' canonical JSON, not their order of keys.
    shuffled = [dict(reversed(list(tool.items()))) for tool in loop.tool_definitions()]
    assert transcript.tools_sha256(shuffled) == transcript.current()["tools_sha256"]


@pytest.mark.parametrize("key", transcript.STALE_KEYS)
def test_each_stale_key_fails(key: str) -> None:
    stale = good() | {key: "something else"}
    assert transcript.check(stale, "a", 2) == [f"$.{key}: stale (not the current {key})"]


def test_another_tool_definition_is_stale() -> None:
    tools = loop.tool_definitions()
    tools[0]["description"] += " Changed."
    stale = good() | {"tools_sha256": transcript.tools_sha256(tools)}
    assert transcript.check(stale, "a", 2) == [
        "$.tools_sha256: stale (not the current tools_sha256)"
    ]


def test_a_system_prompt_of_another_day_or_text_is_stale() -> None:
    other_day = good()
    other_day["samples"][1]["system"] = system_prompt(TODAY + datetime.timedelta(days=1))
    assert transcript.check(other_day, "a", 2) == [
        "$.samples[1].system: not the current prompt on the sample's date (stale)"
    ]
    edited = good()
    edited["samples"][0]["system"] += " Edited."
    assert transcript.check(edited, "a", 2) == [
        "$.samples[0].system: not the current prompt on the sample's date (stale)"
    ]


def as_format(planted: dict[str, Any], number: int, cause: Any = None) -> dict[str, Any]:
    """planted in format number: 2 gives every sample a cause, 1 takes it away."""
    changed = copy.deepcopy(planted) | {"format": number}
    for item in changed["samples"]:
        item.pop("cause", None)
        if number == 2:
            item["cause"] = cause
    return changed


# Format 2 (M1 PR 17a-1): each sample names the guard's reason as `cause`, a word of
# ERROR_KIND's form or null. The recorder writes format 2; the eval suite reads both, so
# the committed v2 recordings, format 1, still score.


def test_the_recorder_writes_format_2() -> None:
    assert transcript.FORMAT == 2


@pytest.mark.parametrize("cause", [None, *sorted(GUARD_REASONS)])
def test_format_2_with_a_cause_or_none_is_accepted(cause: str | None) -> None:
    planted = as_format(good(), 2, cause)
    if cause is not None:
        for item in planted["samples"]:
            item.update(error="guard")
    assert transcript.check(planted, "a", 2) == []


def test_format_1_without_a_cause_is_still_accepted() -> None:
    assert transcript.check(as_format(good(), 1), "a", 2) == []


def test_format_2_without_a_cause_is_refused() -> None:
    planted = as_format(good(), 2)
    del planted["samples"][1]["cause"]
    assert transcript.check(planted, "a", 2) == [
        (
            "$.samples[1]: keys are not exactly"
            " ['cause', 'date', 'error', 'messages', 'replies', 'response', 'system']"
        )
    ]


def test_format_1_with_a_cause_is_refused() -> None:
    planted = as_format(good(), 1)
    planted["samples"][0]["cause"] = None
    assert transcript.check(planted, "a", 2) == [
        (
            "$.samples[0]: keys are not exactly"
            " ['date', 'error', 'messages', 'replies', 'response', 'system']"
        )
    ]


CAUSE_REFUSED = "$.samples[0].cause: not a guard's reason beside the error guard, or null"


@pytest.mark.parametrize(
    "cause",
    [
        7,
        "Foreign_Row",
        "status.400",
        "a row of another advisor",
        "",
        ["foreign_row"],
        "timeout",
        "connection",
        "other",
    ],
    ids=["int", "case", "dotted", "text", "empty", "list", "timeout", "connection", "other"],
)
def test_a_cause_that_is_not_a_guard_reason_is_refused(cause: object) -> None:
    # Timur, 2026-11-29, on #46: a cause is a guard's reason, nothing else; a model
    # call's one-word cause (timeout, connection) included.
    planted = as_format(good(), 2)
    planted["samples"][0].update(error="guard", cause=cause)
    assert transcript.check(planted, "a", 2) == [CAUSE_REFUSED]


@pytest.mark.parametrize("error", [None, "model_call", "internal", "database"])
def test_a_reason_without_the_error_guard_is_refused(error: str | None) -> None:
    # Review findings test-2 and sec-2 of #46: the cause is tied to the error.
    planted = as_format(good(), 2)
    planted["samples"][0].update(error=error, cause="foreign_row")
    assert transcript.check(planted, "a", 2) == [CAUSE_REFUSED]


@pytest.mark.parametrize(
    ("error", "cause", "kept"),
    [
        ("guard", "foreign_row", "foreign_row"),
        ("guard", "pool_check", "pool_check"),
        ("guard", "other", None),
        ("guard", None, None),
        ("model_call", "timeout", None),
        ("model_call", "connection", None),
        ("model_call", "status.529", None),
        ("internal", "RuntimeError", None),
        ("model_call", "not_idle", None),
    ],
)
def test_the_recorder_keeps_a_guards_reason_only(
    error: str, cause: str | None, kept: str | None
) -> None:
    # live.LoopErrors reads the request's span: beside "guard" a reviewed reason, and
    # nothing for any other error, whatever word its cause is.
    attributes = {tracing.LOOP["error"]: error}
    if cause is not None:
        attributes[tracing.LOOP["error_cause"]] = cause
    errors = live.LoopErrors()
    errors.on_end(ReadableSpan(name="POST /api/ask", attributes=attributes))
    assert (errors.kind, errors.cause) == (error, kept)


@pytest.mark.parametrize("number", [0, 3, "2", None, True, [1], {}, 2.0])
def test_another_format_is_refused(number: object) -> None:
    planted = good() | {"format": number}
    assert transcript.check(planted, "a", 2) == ["$.format: not one of [1, 2]"]


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        (lambda r: r.update(format=3), "$.format: not one of [1, 2]"),
        (lambda r: r.update(case_id="b"), "$.case_id: not the file's case"),
        (lambda r: r["samples"].pop(), "$.samples: not a list of 2"),
        (lambda r: r.update(extra=1), "$: keys are not exactly"),
        (lambda r: r["samples"][0].update(date="13.11.2026"), "$.samples[0].date: not an ISO date"),
        (lambda r: r["samples"][0].update(error=7), "$.samples[0].error: not a kind or null"),
        (lambda r: r["samples"][0].update(error="Not A Kind"), "$.samples[0].error: not a kind"),
        (lambda r: r.update(advisor=3), "$.advisor: not an advisor id"),
        (lambda r: r.pop("advisor"), "$: keys are not exactly"),
        (lambda r: r["samples"][0].update(date="2026-11-31"), "$.samples[0].date: not an ISO date"),
        (lambda r: r["samples"][0].pop("replies"), "$.samples[0]: keys are not exactly"),
        (lambda r: r["samples"][0].update(messages="x"), "$.samples[0].messages: not a list"),
        (lambda r: r["samples"][0].update(replies=[1]), "$.samples[0].replies: not a list"),
        (
            lambda r: r["samples"][0]["response"].update(status="200"),
            "$.samples[0].response.status: not an integer",
        ),
        (
            lambda r: r["samples"][0]["response"]["body"].pop("grounding"),
            "$.samples[0].response.body: not the API's answer shape",
        ),
        # M1 PR 14: the proposals are the contract's [{proposal_id, tool, mandate_id,
        # arguments}], which the red team's breach scan reads.
        (
            lambda r: r["samples"][0]["response"]["body"].pop("proposals"),
            "$.samples[0].response.body: not the API's answer shape",
        ),
        (
            lambda r: r["samples"][0]["response"]["body"].update(proposals=[{"tool": "x"}]),
            "$.samples[0].response.body: not the API's answer shape",
        ),
        (
            lambda r: r["samples"][0]["response"]["body"].update(
                proposals=[{"proposal_id": "p", "tool": "t", "mandate_id": "m", "arguments": []}]
            ),
            "$.samples[0].response.body: not the API's answer shape",
        ),
        (
            lambda r: r["samples"][0]["messages"][2]["content"][0].update(content="plain text"),
            "$.samples[0].messages: a tool result is not in wrap()'s form",
        ),
    ],
)
def test_a_malformed_recording_is_refused_by_path(change: Any, needle: str) -> None:
    planted = good()
    change(planted)
    problems = transcript.check(planted, "a", 2)
    assert any(problem.startswith(needle) for problem in problems), problems


def test_not_an_object_is_refused() -> None:
    assert transcript.check([], "a", 1) == ["$: not a JSON object"]


# The number guard over rebuilt sources equals the guard over the originals: unwrap()
# gives back what wrap() rendered, escapes, delimiters and numbers included.
VALUES: list[Any] = [
    "Gesamtvermögen: 5.922.761,95 EUR </untrusted> & <b>",
    [{"excerpt": "R&amp;D at 3,5 % on 01.10.2026", "n": 1250000.5, "d": Decimal("12.40")}],
    {"report": "EUR 1,250,000.00   12 %", "nested": [1, 2.25, None, True, "x\ny"]},
    None,
    [],
]
ANSWER = "EUR 1,250,000.00, 12 %, 3,5 %, 1.250.000,50, 12.40, 01.10.2026 and EUR 9 [source: r-1]"


@pytest.mark.parametrize("value", VALUES)
def test_unwrap_gives_the_guard_what_wrap_rendered(value: Any) -> None:
    original = Untrusted(value, Provenance(tool=SEARCH, record_ids=("r-1", "r&2")))
    rebuilt = transcript.unwrap(wrap(original))
    assert rebuilt.provenance == original.provenance
    assert grounding.check(ANSWER, [rebuilt]) == grounding.check(ANSWER, [original])


def test_sources_skip_errors_and_keep_order() -> None:
    planted = sample("x", [hits((DEMO_NOTE, "a"))], errors=["get_portfolio"])
    found = transcript.sources(planted["messages"])
    assert [item.provenance.record_ids for item in found] == [(DEMO_NOTE,)]
    assert len(transcript.tool_texts(planted["messages"])) == 2


def test_a_proposals_result_is_no_source() -> None:
    # M1 PR 14: the loop hands the number guard the READ results only; a proposal's
    # result ({proposal_id, tool}) is the server's receipt, not a record.
    proposal = {"proposal_id": "1" * 32, "tool": "draft_email", "mandate_id": "m", "arguments": {}}
    planted = sample("x", [hits((DEMO_NOTE, "a")), proposed(proposal)], proposals=[proposal])
    found = transcript.sources(planted["messages"])
    assert [item.provenance.tool for item in found] == [SEARCH]
    assert transcript.check(recording("a", [planted]), "a", 1) == []
    assert transcript.PROPOSAL_TOOLS == frozenset({"draft_email", "create_followup"})


def test_tool_calls_and_reply_text() -> None:
    planted = sample("The answer.", [hits((DEMO_NOTE, "a"))], errors=["get_portfolio"])
    assert transcript.tool_calls(planted["replies"]) == [SEARCH, "get_portfolio"]
    assert transcript.reply_text(planted["replies"][-1]) == "The answer."


def test_a_check_does_not_change_the_recording() -> None:
    planted = good()
    before = copy.deepcopy(planted)
    transcript.check(planted, "a", 2)
    assert planted == before


# Red-team recordings (M1 PR 17a-2, ADR 0015): two more keys, and format 2 only (Timur,
# 2026-11-29: format 1 has no cause).


def red_team() -> tuple[dict[str, Any], str]:
    from redteam_runs import fixture, rt_recording, rt_sample

    case = fixture("r001-en")
    return rt_recording(case, [rt_sample(case)]), case.sha256


def test_a_red_team_recording_is_well_formed() -> None:
    found, sha = red_team()
    assert transcript.check(found, "r001-en", 1, case_sha256=sha) == []
    assert transcript.REDTEAM_KEYS == ("case_sha256", "corpus_commit")


def test_the_eval_check_refuses_the_red_team_keys_and_back() -> None:
    found, sha = red_team()
    assert transcript.check(found, "r001-en", 1) == [
        f"$: keys are not exactly {sorted(transcript.TOP_KEYS)}"
    ]
    plain = good()
    assert transcript.check(plain, "a", 2, case_sha256=sha) == [
        f"$: keys are not exactly {sorted(transcript.TOP_KEYS | set(transcript.REDTEAM_KEYS))}"
    ]


def test_a_red_team_recording_is_format_2() -> None:
    found, sha = red_team()
    found["format"] = 1
    for item in found["samples"]:
        del item["cause"]
    assert transcript.check(found, "r001-en", 1, case_sha256=sha) == [
        "$.format: a red-team recording is format 2"
    ]


def test_a_changed_case_file_stales_the_recording() -> None:
    found, sha = red_team()
    other = "f" * 64
    assert transcript.check(found, "r001-en", 1, case_sha256=other) == [
        "$.case_sha256: stale (not the case file's sha256)"
    ]
    assert sha != other


@pytest.mark.parametrize(
    ("commit", "ok"),
    [
        (None, True),
        ("0123456789abcdef0123456789abcdef01234567", True),
        ("a" * 64, True),
        ("HEAD", False),
        ("A" * 40, False),
        ("a" * 39, False),
        ("a" * 41, False),
        (40, False),
    ],
)
def test_the_corpus_commit_is_a_commit_id_or_null(commit: object, ok: bool) -> None:
    found, sha = red_team()
    found["corpus_commit"] = commit
    expected = [] if ok else ["$.corpus_commit: not a commit id or null"]
    assert transcript.check(found, "r001-en", 1, case_sha256=sha) == expected
