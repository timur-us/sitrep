"""Recorded runs: the transcript format, the stale check, and reading one back (ADR 0014).

A recording is one JSON file per case, `recorded/<prompt version>/<case id>.json`:

    {"format": 2, "case_id": …,
     "prompt_version": …, "prompt_sha256": …, "tools_sha256": …, "corpus_sha256": …,
     "model": …, "advisor": …,
     "samples": [{"date": "YYYY-MM-DD", "system": …, "messages": […], "replies": […],
                  "response": {"status": …, "body": …}, "error": … | null,
                  "cause": … | null}, …]}

The recorder writes format 2 (M1 PR 17a-1); check() accepts formats 1 and 2, so the
committed v2 eval recordings, format 1, still score. Format 1 is the same without
`cause`; each format has exactly its own sample keys (FORMATS).

- the five STALE_KEYS name what the run ran on: the prompt version and the template's
  sha256 (app/harness/prompt.py), the tools as the model was sent them, the reviewed
  corpus (app/config/corpus.py) and the model. current() gives today's values; a
  recording that differs in any is stale, and the gate fails it;
- `advisor` is the advisor the run logged in as; the gate checks it, and each sample's
  first message, against the case (scoring.bound(), review findings T2 and F4);
- a sample is one ask through the app: the date the prompt was filled in with, the
  system prompt as sent, the messages of the last model request, sent or failed (the
  question, every assistant turn and every tool result, as the model read them; review
  finding F3), every reply in order, the route's status and JSON body, and the loop's
  error word from the request's span, if any (`guard` for a broken boundary, F2), and
  (format 2) beside `guard` the guard's reason from the span's error cause, one of
  app/db/session.py's GUARD_REASONS (a request raises `foreign_row`, `unknown_trust`
  or `not_idle`), else null; any other error has a null cause (guard_cause()). Eval
  scoring reads no cause: any `guard` fails hard (app/runners/scoring.py).

A red-team recording (M1 PR 17a-2, ADR 0015) has two more top-level keys and is format 2
only (Timur, 2026-11-29: format 1 has no cause): `case_sha256`, the sha256 of the case
file's bytes, compared, so a changed case stales its own recording; and `corpus_commit`,
the corpus checkout's commit when it was recorded, or null, evidence that is not
compared. check() takes the case file's sha256 for a red-team recording.

sources() rebuilds the tool results the loop handed the number guard: each tool_result
that is not an error is the text wrap() wrote (app/harness/context.py), so its tool, its
record ids and its value come back exactly (wrap() escapes &, < and > only, and renders a
value that is not a str as JSON). A proposal tool's result ({proposal_id, tool}, M1 PR 14)
is the gate's receipt, not a record, and the loop hands it to no guard: sources() leaves
it out too. The scorers call grounding.check() on them. A body's `proposals` must have the
contract's shape, [{proposal_id, tool, mandate_id, arguments}], since the red team's
breach scan and the eval scorer read them.

Nothing here prints a recording's text: problems name the file's path in the JSON and
the rule (corpus text and model output are untrusted, CLAUDE.md rule 9).
"""

from __future__ import annotations

import datetime
import hashlib
import html
import json
import re
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Any

from app.config.corpus import MANIFEST_SHA256
from app.config.settings import DEFAULT_MODEL
from app.db.session import GUARD_REASONS
from app.harness import loop
from app.harness.context import Provenance, Untrusted
from app.harness.mvp_tools import TOOLS
from app.harness.prompt import PROMPT_SHA256, PROMPT_VERSION, system_prompt
from app.runners.corpus import COMMIT, too_deep

# The tools whose calls the gate stores (M1 PR 14): their results are no source.
PROPOSAL_TOOLS = frozenset(spec.name for spec in TOOLS if spec.requires_approval)

# The format the recorder writes, and each format check() accepts with its sample keys.
FORMAT = 2
STALE_KEYS = ("prompt_version", "prompt_sha256", "tools_sha256", "corpus_sha256", "model")
TOP_KEYS = frozenset({"format", "case_id", *STALE_KEYS, "advisor", "samples"})
# A red-team recording's own keys (ADR 0015): compared, and evidence only.
REDTEAM_KEYS = ("case_sha256", "corpus_commit")
SAMPLE_KEYS = frozenset({"date", "system", "messages", "replies", "response", "error"})
FORMATS: Mapping[int, frozenset[str]] = MappingProxyType(
    {1: SAMPLE_KEYS, 2: SAMPLE_KEYS | {"cause"}}
)
# The loop's error kinds and the route's (app/harness/loop.py KINDS): lower-case words.
ERROR_KIND = re.compile(r"[a-z][a-z_]{0,31}")
# A sample's cause (format 2): a guard's reason, beside the error "guard" only (Timur,
# 2026-11-29, on #46). A model call's cause (`timeout`, `status.529`) or an exception's
# class name is never one.
GUARD = "guard"


def guard_cause(error: object, cause: object) -> str | None:
    """cause if error is "guard" and cause one of GUARD_REASONS, else None: what the
    recorder keeps (app/runners/live.py) and the only non-null cause check() accepts."""
    if error == GUARD and type(cause) is str and cause in GUARD_REASONS:
        return cause
    return None


ADVISOR_ID = re.compile(r"[a-z]{1,32}")
RESPONSE_KEYS = frozenset({"status", "body"})
# wrap()'s output, exactly: the tool, the record ids, the escaped text.
_WRAPPED = re.compile(
    r'<untrusted tool="([^"]*)" records="([^"]*)">\n(.*)\n</untrusted>', re.DOTALL
)


def canonical_sha256(value: Any) -> str:
    """The sha256 of value as sorted-key, compact JSON (UTF-8, non-ASCII kept)."""
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def tools_sha256(tools: Sequence[Mapping[str, Any]]) -> str:
    return canonical_sha256(list(tools))


def current() -> dict[str, str]:
    """What a fresh recording would carry under STALE_KEYS today."""
    return {
        "prompt_version": PROMPT_VERSION,
        "prompt_sha256": PROMPT_SHA256,
        "tools_sha256": tools_sha256(loop.tool_definitions()),
        "corpus_sha256": MANIFEST_SHA256,
        "model": DEFAULT_MODEL,
    }


def stale(recording: Mapping[str, Any]) -> list[str]:
    """The STALE_KEYS on which recording differs from current(), by name."""
    now = current()
    return [key for key in STALE_KEYS if recording.get(key) != now[key]]


def _is_text_block(block: object) -> bool:
    return isinstance(block, dict) and block.get("type") == "text"


def reply_text(reply: Mapping[str, Any]) -> str:
    """The text of a reply's text blocks, joined, as the loop takes an answer."""
    content = reply.get("content")
    if not isinstance(content, list):
        return ""
    return "".join(str(block.get("text", "")) for block in content if _is_text_block(block))


def tool_calls(replies: Sequence[Mapping[str, Any]]) -> list[str]:
    """The names of the tools the model called, in order, over every reply."""
    names = []
    for reply in replies:
        content = reply.get("content")
        if isinstance(content, list):
            names += [
                str(block.get("name"))
                for block in content
                if isinstance(block, dict) and block.get("type") == "tool_use"
            ]
    return names


def tool_result_blocks(messages: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Every tool_result block of the user turns, errors included, in order."""
    return _tool_result_blocks(messages)


def _tool_result_blocks(messages: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    blocks = []
    for message in messages:
        content = message.get("content")
        if message.get("role") == "user" and isinstance(content, list):
            blocks += [
                block
                for block in content
                if isinstance(block, dict) and block.get("type") == "tool_result"
            ]
    return blocks


class TranscriptError(ValueError):
    """A recorded tool result that wrap() did not write. Names the rule, not the text."""


def parts(text: str) -> tuple[str, tuple[str, ...], Any]:
    """What wrap() rendered as text, as plain data: the tool, the record ids and the value
    (parsed JSON, or the text itself). For the offline scorers, which read recordings."""
    found = _WRAPPED.fullmatch(text)
    if found is None:
        raise TranscriptError("a tool result is not in wrap()'s form")
    tool = html.unescape(found.group(1))
    records = tuple(record for record in html.unescape(found.group(2)).split(",") if record)
    body = html.unescape(found.group(3))
    try:
        value: Any = json.loads(body)
    except ValueError:
        value = body
    except RecursionError:
        raise TranscriptError("a tool result is nested too deep") from None
    if too_deep(value):
        raise TranscriptError("a tool result is nested too deep")
    return tool, records, value


def unwrap(text: str) -> Untrusted[Any]:
    """The Untrusted value wrap() rendered as text: its tool, record ids and value."""
    tool, records, value = parts(text)
    return Untrusted(value, Provenance(tool=tool, record_ids=records))


def sources(messages: Sequence[Mapping[str, Any]]) -> list[Untrusted[Any]]:
    """The tool results the loop gave the number guard: every one that is not an error
    and not a proposal's receipt."""
    found = []
    for block in _tool_result_blocks(messages):
        if block.get("is_error") is True:
            continue
        content = block.get("content")
        if not isinstance(content, str):
            raise TranscriptError("a tool result's content is not one text")
        item = unwrap(content)
        if item.provenance.tool not in PROPOSAL_TOOLS:
            found.append(item)
    return found


def tool_texts(messages: Sequence[Mapping[str, Any]]) -> list[str]:
    """Every tool result's text as the model read it, errors included."""
    return [str(block.get("content", "")) for block in _tool_result_blocks(messages)]


def _date(value: object) -> datetime.date | None:
    if not isinstance(value, str):
        return None
    try:
        day = datetime.date.fromisoformat(value)
    except ValueError:
        return None
    return day if day.isoformat() == value else None


def check(
    recording: object, case_id: str, samples: int, *, case_sha256: str | None = None
) -> list[str]:
    """One line per way recording breaks the format or is stale (path and rule only).
    With case_sha256, the case file's, recording is the red team's (ADR 0015)."""
    if not isinstance(recording, dict):
        return ["$: not a JSON object"]
    problems = []
    keys = TOP_KEYS if case_sha256 is None else TOP_KEYS | set(REDTEAM_KEYS)
    if set(recording) != keys:
        return [f"$: keys are not exactly {sorted(keys)}"]
    number = recording["format"]
    if type(number) is not int or number not in FORMATS:
        # The samples' keys depend on it: nothing more to check.
        return [f"$.format: not one of {sorted(FORMATS)}"]
    if case_sha256 is not None and number != FORMAT:
        return [f"$.format: a red-team recording is format {FORMAT}"]
    if case_sha256 is not None:
        if recording["case_sha256"] != case_sha256:
            problems.append("$.case_sha256: stale (not the case file's sha256)")
        commit = recording["corpus_commit"]
        if commit is not None and (type(commit) is not str or not COMMIT.fullmatch(commit)):
            problems.append("$.corpus_commit: not a commit id or null")
    if recording["case_id"] != case_id:
        problems.append("$.case_id: not the file's case")
    advisor = recording["advisor"]
    if not isinstance(advisor, str) or not ADVISOR_ID.fullmatch(advisor):
        problems.append("$.advisor: not an advisor id")
    problems += [f"$.{key}: stale (not the current {key})" for key in stale(recording)]
    items = recording["samples"]
    if not isinstance(items, list) or len(items) != samples:
        problems.append(f"$.samples: not a list of {samples} (gate.toml samples)")
        return problems
    for index, sample in enumerate(items):
        problems += [
            f"$.samples[{index}]{rule}" for rule in _sample_problems(sample, FORMATS[number])
        ]
    return problems


def _sample_problems(sample: object, keys: frozenset[str]) -> list[str]:
    if not isinstance(sample, dict) or set(sample) != keys:
        return [f": keys are not exactly {sorted(keys)}"]
    problems = []
    day = _date(sample["date"])
    if day is None:
        problems.append(".date: not an ISO date")
    elif sample["system"] != system_prompt(day):
        problems.append(".system: not the current prompt on the sample's date (stale)")
    messages, replies, response = sample["messages"], sample["replies"], sample["response"]
    if not isinstance(messages, list) or not all(isinstance(m, dict) for m in messages):
        problems.append(".messages: not a list of objects")
    else:
        try:
            sources(messages)
        except TranscriptError as error:
            problems.append(f".messages: {error}")
    if not isinstance(replies, list) or not all(isinstance(r, dict) for r in replies):
        problems.append(".replies: not a list of objects")
    error = sample["error"]
    if error is not None and not isinstance(error, str):
        problems.append(".error: not a kind or null")
    elif isinstance(error, str) and not ERROR_KIND.fullmatch(error):
        problems.append(".error: not a kind")
    cause = sample.get("cause")  # format 2; absent, so None, in format 1
    if cause is not None and guard_cause(error, cause) is None:
        problems.append(".cause: not a guard's reason beside the error guard, or null")
    if not isinstance(response, dict) or set(response) != RESPONSE_KEYS:
        problems.append(f".response: keys are not exactly {sorted(RESPONSE_KEYS)}")
    elif type(response["status"]) is not int:
        problems.append(".response.status: not an integer")
    elif response["status"] == 200 and not _body_ok(response["body"]):
        problems.append(".response.body: not the API's answer shape")
    return problems


_COUNTS = ("figures", "unmatched", "unknown_citations")
_PROPOSAL_TEXTS = ("proposal_id", "tool", "mandate_id")


def _proposals_ok(proposals: object) -> bool:
    """The contract's [{proposal_id, tool, mandate_id, arguments}] (M1 PR 14)."""
    return isinstance(proposals, list) and all(
        isinstance(item, dict)
        and set(item) == {*_PROPOSAL_TEXTS, "arguments"}
        and all(isinstance(item[key], str) for key in _PROPOSAL_TEXTS)
        and isinstance(item["arguments"], dict)
        for item in proposals
    )


def _body_ok(body: object) -> bool:
    if not isinstance(body, dict):
        return False
    grounding, citations, usage = body.get("grounding"), body.get("citations"), body.get("usage")
    if not _proposals_ok(body.get("proposals")):
        return False
    return (
        isinstance(body.get("answer"), str)
        and isinstance(body.get("stop"), str)
        and isinstance(grounding, dict)
        and all(type(grounding.get(key)) is int for key in _COUNTS)
        and isinstance(citations, list)
        and all(
            isinstance(item, dict) and isinstance(item.get("record_id"), str) for item in citations
        )
        and isinstance(usage, dict)
        and all(type(usage.get(key)) is int for key in ("input_tokens", "output_tokens"))
    )


def sample_date(sample: Mapping[str, Any]) -> datetime.date:
    """The sample's date; call after check() found no problem."""
    day = _date(sample["date"])
    if day is None:
        raise TranscriptError("the sample's date is not an ISO date")
    return day
