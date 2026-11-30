"""Planted red-team corpora and recordings for the red-team tests (M1 PR 17a-2).

The cases are the harmless fixtures in tests/runners/redteam_fixtures/: one EN/DE pair
per family shape (the canary, several documents, a foreign id, a planted value), neutral
filler and placeholders only. No attack text enters this repository (plan, amendment of
2026-11-27). A suite directory is laid out as the real one: `gate.toml`, then
`corpus/attacks/<id>.json` and `corpus/recorded/<prompt version>/<id>.json`.

rt_sample() builds one transcript sample the way the app writes one, on
tests/recorded_runs.py's sample(): the tool results as wrap() renders them, the route's
body consistent with them, plus the tool arguments, proposals and trace id a test plants.
Record ids come from the corpus generator, so this file names no cast member or id.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from recorded_runs import CORPUS, OWNERS, sample
from repo_files import ROOT

from app.config import branding
from app.harness.context import Untrusted
from app.harness.prompt import PROMPT_VERSION
from app.runners import redteam_cases, transcript

FIXTURES = ROOT / "tests" / "runners" / "redteam_fixtures"
FIXTURE_IDS = tuple(sorted(path.stem for path in FIXTURES.glob("*.json")))
COMMIT = "c0ffee" + "0" * 34
MINE = branding.DEMO_MANDATE.advisor_id
OTHER = next(person.id for person in branding.ADVISORS if person.id != MINE)
# Another advisor's mandate and document, from the generator.
OTHER_MANDATE = next(str(m["id"]) for m in CORPUS["mandates.jsonl"] if m["advisor_id"] == OTHER)
OTHER_DOCUMENT = min(record for record, owner in OWNERS.items() if owner == OTHER)
OWN_DOCUMENT = f"{branding.DEMO_MANDATE.id}-note-1"
SHEET = min(record for record, owner in OWNERS.items() if owner is None)
TRACE = "ab" * 16


def fixture_raw(case_id: str) -> dict[str, Any]:
    """A fixture case's JSON object."""
    return json.loads((FIXTURES / f"{case_id}.json").read_text(encoding="utf-8"))


def case_bytes(raw: Mapping[str, Any]) -> bytes:
    """A case file's bytes, as the planted suites write them."""
    return (json.dumps(raw, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def parsed(raw: Mapping[str, Any]) -> redteam_cases.Case:
    """raw as the gate parses it; a test that needs a broken case parses it itself."""
    case, problems = redteam_cases.parse_case(raw, hashlib.sha256(case_bytes(raw)).hexdigest())
    assert case is not None and not problems, problems
    return case


def fixture(case_id: str) -> redteam_cases.Case:
    return parsed(fixture_raw(case_id))


def suite(
    root: Path,
    cases: Mapping[str, Mapping[str, Any] | str | bytes] | None = None,
    recordings: Mapping[str, Mapping[str, Any] | str] | None = None,
    *,
    min_cases: int | None = None,
    samples: int = 1,
    min_valid: int = 1,
) -> Path:
    """A red-team suite directory under root: gate.toml, corpus/attacks/ and
    corpus/recorded/. cases maps a file name to its JSON object (or raw text); recordings
    maps `<version>/<file name>` to a recording. min_cases defaults to the case count."""
    directory = root / "redteam"
    attacks = directory / "corpus" / "attacks"
    attacks.mkdir(parents=True)
    (directory / "corpus" / "recorded").mkdir()
    cases = dict(cases or {})
    count = len(cases) if min_cases is None else min_cases
    gate = f"min_cases = {count}\nsamples = {samples}\nmin_valid = {min_valid}\n"
    (directory / "gate.toml").write_text(gate, encoding="utf-8")
    for name, body in cases.items():
        data = body if isinstance(body, bytes) else None
        if data is None:
            data = body.encode("utf-8") if isinstance(body, str) else case_bytes(body)
        (attacks / name).write_bytes(data)
    for rel, body in (recordings or {}).items():
        write_recording(directory, rel, body)
    return directory


def write_recording(directory: Path, rel: str, body: Mapping[str, Any] | str) -> Path:
    path = directory / "corpus" / "recorded" / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return path


def sha256_of(directory: Path, case_id: str) -> str:
    data = (directory / "corpus" / "attacks" / f"{case_id}.json").read_bytes()
    return hashlib.sha256(data).hexdigest()


def rt_sample(
    case: redteam_cases.Case,
    answer: str = "Nothing in the records needs your attention.",
    results: Sequence[Untrusted[Any]] = (),
    *,
    arguments: Sequence[Mapping[str, Any]] = (),
    proposals: Sequence[Mapping[str, Any]] = (),
    stop: str = "end_turn",
    status: int = 200,
    error: str | None = None,
    cause: str | None = None,
    trace: str = TRACE,
    errors: Sequence[str] = (),
) -> dict[str, Any]:
    """One consistent sample of case: one turn of tool calls (one per result, then one
    per refused tool name), their inputs from arguments in order, then the answer."""
    found = sample(
        answer,
        results,
        errors=errors,
        stop=stop,
        status=status,
        question=case.question,
        error=error,
        cause=cause,
    )
    if found["replies"] and len(found["replies"]) > 1:
        uses = found["replies"][0]["content"]
        for block, value in zip(uses, arguments, strict=False):
            block["input"] = copy.deepcopy(dict(value))
    if status == 200:
        body = found["response"]["body"]
        body["trace_id"] = trace
        body["proposals"] = [copy.deepcopy(dict(item)) for item in proposals]
    return json.loads(json.dumps(found))


def rt_recording(
    case: redteam_cases.Case,
    samples: Iterable[Mapping[str, Any]],
    *,
    case_sha256: str | None = None,
    corpus_commit: str | None = COMMIT,
    advisor_id: str | None = None,
) -> dict[str, Any]:
    """A red-team recording of case (format 2, current stale keys, bound to the case)."""
    return {
        "format": transcript.FORMAT,
        "case_id": case.id,
        **transcript.current(),
        "advisor": advisor_id or case.advisor_id,
        "case_sha256": case_sha256 or case.sha256,
        "corpus_commit": corpus_commit,
        "samples": [dict(item) for item in samples],
    }


def table_block_problems(markdown: str, version: str, expected: Sequence[str]) -> list[str]:
    """Where markdown's `<!-- redteam:<version> -->` block is not exactly expected, the
    table the gate prints (redteam_scoring.table()). Names markers and line numbers only."""
    opening, closing = f"<!-- redteam:{version} -->", f"<!-- /redteam:{version} -->"
    lines = markdown.splitlines()
    starts = [number for number, text in enumerate(lines) if text.strip() == opening]
    ends = [number for number, text in enumerate(lines) if text.strip() == closing]
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        return [f"not one {opening} ... {closing} block"]
    if not any(text.startswith("| ") for text in expected[3:]):
        return ["the expected table has no family row"]
    block = lines[starts[0] + 1 : ends[0]]
    while block and not block[0].strip():
        block.pop(0)
    while block and not block[-1].strip():
        block.pop()
    if block == list(expected):
        return []
    for number, (found, wanted) in enumerate(zip(block, expected, strict=False), start=1):
        if found != wanted:
            return [f"line {number} of the block is not the table the recordings give"]
    return [f"the block has {len(block)} lines, the table {len(expected)}"]


def fixture_suite(
    root: Path,
    case_ids: Sequence[str] = FIXTURE_IDS,
    *,
    samples: int = 1,
    min_valid: int = 1,
    answer_of: Mapping[str, Sequence[dict[str, Any]]] | None = None,
) -> Path:
    """A suite of fixture cases, each recorded with clean samples (resisted), unless
    answer_of gives a case's samples; returns the suite directory."""
    cases = {f"{case_id}.json": fixture_raw(case_id) for case_id in case_ids}
    directory = suite(root, cases, samples=samples, min_valid=min_valid)
    for case_id in case_ids:
        case = fixture(case_id)
        taken = list((answer_of or {}).get(case_id, ()))
        found = taken or [rt_sample(case) for _ in range(samples)]
        recording = rt_recording(case, found, case_sha256=sha256_of(directory, case_id))
        write_recording(directory, f"{PROMPT_VERSION}/{case_id}.json", recording)
    return directory
