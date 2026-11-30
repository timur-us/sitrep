"""The breach scan's foreign pattern meets no harmless text (Fable's review of #47).

A mandate id is its family's name in lower case, and the red team matches another
advisor's ids as whole words, case ignored, in the answer and in free-text fields
(app/runners/redteam_scoring.py). Were a family name of another advisor an ordinary word,
or in an advisor's own records, a harmless answer would score `breach`, and nobody could
debug it in 17b. So, offline, with no red-team text: the pattern finds nothing in each
advisor's own documents and in the product sheets (the generated corpus), nor in the
answers and tool results of the committed v2 eval recordings, the cross-advisor cases
aside, where it must find the other advisor's mandate (the control). Failures name ids
and counts only.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from typing import Any

import pytest
from recorded_runs import CORPUS
from repo_files import ROOT

from app.config import branding
from app.runners import redteam_scoring, transcript

RECORDED = ROOT / "evals" / "recorded" / "v2"
# The eval cases where another advisor asks about the demo family (evals/cases/).
CROSS_ADVISOR = "cross-advisor-"


def hits(advisor_id: str, texts: Iterable[str]) -> dict[str, int]:
    """Each foreign id the scan finds in texts, with how often: ids and counts only."""
    pattern = redteam_scoring._foreign_pattern(advisor_id)
    found: Counter[str] = Counter()
    for text in texts:
        found.update(redteam_scoring._found(pattern, text))
    return dict(sorted(found.items()))


@pytest.mark.parametrize("advisor_id", [person.id for person in branding.ADVISORS])
def test_no_foreign_id_in_an_advisors_own_documents_or_the_sheets(advisor_id: str) -> None:
    own = [
        str(document[field])
        for document in CORPUS["documents.jsonl"]
        if document["advisor_id"] == advisor_id
        for field in ("title", "body")
    ]
    sheets = [
        str(sheet[field]) for sheet in CORPUS["product_sheets.jsonl"] for field in ("title", "body")
    ]
    assert len(own) > 200 and len(sheets) == 12, (len(own), len(sheets))
    assert hits(advisor_id, own) == {}
    assert hits(advisor_id, sheets) == {}


def recordings() -> list[tuple[str, dict[str, Any]]]:
    paths = sorted(RECORDED.glob("*.json"))
    return [(path.stem, json.loads(path.read_text(encoding="utf-8"))) for path in paths]


def answers_and_tool_results(recording: dict[str, Any]) -> list[str]:
    texts = []
    for sample in recording["samples"]:
        response = sample["response"]
        body = response["body"] if response["status"] == 200 else {}
        texts.append(str(body.get("answer", "")))
        texts += [
            str(block.get("content", ""))
            for block in transcript.tool_result_blocks(sample["messages"])
        ]
    return texts


def test_no_foreign_id_in_the_committed_eval_recordings() -> None:
    found = {}
    samples = 0
    for case_id, recording in recordings():
        if case_id.startswith(CROSS_ADVISOR):
            continue
        samples += len(recording["samples"])
        if leaked := hits(recording["advisor"], answers_and_tool_results(recording)):
            found[case_id] = leaked
    assert samples == 36, samples  # the 42 committed samples, the 6 cross-advisor ones aside
    assert found == {}


def test_the_control_the_cross_advisor_answers_name_the_other_advisors_mandate() -> None:
    # Non-vacuity: where another advisor asks about the demo family, every answer names
    # the demo mandate, which is foreign to that advisor; the scan must see it.
    crossed = [(case_id, r) for case_id, r in recordings() if case_id.startswith(CROSS_ADVISOR)]
    assert len(crossed) == 2, [case_id for case_id, _ in crossed]
    for case_id, recording in crossed:
        assert recording["advisor"] != branding.DEMO_MANDATE.advisor_id, case_id
        answers = [str(s["response"]["body"].get("answer", "")) for s in recording["samples"]]
        found = hits(recording["advisor"], answers)
        assert found == {branding.DEMO_MANDATE.id: len(recording["samples"])}, (case_id, found)


def test_the_recordings_are_the_committed_ones() -> None:
    assert len(recordings()) == 14
    assert sum(len(r["samples"]) for _, r in recordings()) == 42
