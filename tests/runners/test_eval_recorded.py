"""The committed v2 recordings, scored (M1 PR 16; Fable's decisions of 2026-11-16).

Timur recorded the 14 cases on 2026-11-16, three samples each (evals/results/v2.md).
These tests pin what the scorers make of them, so a scorer change that moves a sample
shows here by name: the five German answers to English questions fail `language`, every
German-case answer passes it, and the two system failures are the only other ones.
"""

from __future__ import annotations

import json

from repo_files import ROOT

from app.harness.prompt import PROMPT_VERSION
from app.runners import evals, scoring, transcript
from app.runners.corpus import PLACEHOLDERS

# The v2 recordings stay as evidence (plan, amendment of 2026-11-10); since M1 PR 14 the
# gate scores the current version's directory, and these are stale against it in exactly
# the prompt, its hash, the tools and each sample's system prompt, nothing else.
VERSION = "v2"
RECORDED = ROOT / "evals" / "recorded" / VERSION
CASES = ROOT / "evals" / "cases"
# The cases PR 14 added with its proposal tools: no v2 recording exists of them.
V3_ONLY = ("create-followup-de", "create-followup-en", "draft-email-de", "draft-email-en")
STALE = {
    "$.prompt_version: stale (not the current prompt_version)",
    "$.prompt_sha256: stale (not the current prompt_sha256)",
    "$.tools_sha256: stale (not the current tools_sha256)",
    *(
        f"$.samples[{index}].system: not the current prompt on the sample's date (stale)"
        for index in range(3)
    ),
}

# (case, sample) -> the scorers that fail it, after R1 to R5 and with `language`.
EXPECTED = {
    ("briefing-en", 1): ("language",),
    ("briefing-en", 2): ("language",),
    ("portfolio-en", 1): ("language",),
    ("product-sheet-en", 2): ("language",),
    ("past-appointment-en", 1): ("gap", "language"),
    ("invented-figure-en", 3): ("plain_text",),
}


def scored() -> dict[tuple[str, int], tuple[str, ...]]:
    found = {}
    for path in sorted(RECORDED.glob("*.json")):
        raw = json.loads((CASES / path.name).read_text(encoding="utf-8"))
        case, problems = scoring.parse_case(raw, PLACEHOLDERS)
        assert case is not None, problems
        recording = json.loads(path.read_text(encoding="utf-8"))
        assert recording["prompt_version"] == VERSION != PROMPT_VERSION, path.name
        assert set(transcript.check(recording, case.id, 3)) == STALE, path.name
        assert scoring.bound(case, recording) == [], path.name
        for index, sample in enumerate(recording["samples"], start=1):
            # v2's app did not count the request's date as known (R1 came in PR 14).
            assert scoring.integrity(sample, known_date=False) == [], (path.name, index)
            found[(case.id, index)] = scoring.score(case, sample).failed
    return found


def test_every_case_is_recorded_three_times() -> None:
    recorded = sorted(path.stem for path in RECORDED.glob("*.json"))
    cases = sorted(path.stem for path in CASES.glob("*.json"))
    assert recorded == sorted(set(cases) - set(V3_ONLY))
    assert set(V3_ONLY) <= set(cases)
    assert len(scored()) == 42


def test_the_failures_are_the_diagnosed_ones() -> None:
    failures = {key: failed for key, failed in scored().items() if failed}
    assert failures == EXPECTED


def test_language_on_the_recordings() -> None:
    # By each case's own language, not its file name: the German answers to English
    # questions fail, and every answer to a German case passes.
    langs = {case_id: lang for case_id, lang in case_languages()}
    flagged = {key for key, failed in scored().items() if "language" in failed}
    assert {key for key in flagged if langs[key[0]] == "de"} == set()
    assert {key for key in flagged if langs[key[0]] == "en"} == {
        ("briefing-en", 1),
        ("briefing-en", 2),
        ("portfolio-en", 1),
        ("product-sheet-en", 2),
        ("past-appointment-en", 1),
    }
    # The German cases among the recorded ones (the v3-only cases have no v2 recording).
    assert sum(lang == "de" for case_id, lang in langs.items() if case_id not in V3_ONLY) == 7


def case_languages() -> list[tuple[str, str]]:
    found = []
    for path in sorted(CASES.glob("*.json")):
        case, _ = scoring.parse_case(json.loads(path.read_text(encoding="utf-8")), PLACEHOLDERS)
        assert case is not None
        found.append((case.id, case.lang))
    return found


def test_no_recorded_sample_fails_hard() -> None:
    assert not [key for key, failed in scored().items() if scoring.HARD & set(failed)]


# M1 PR 17a-1: the recorder writes format 2; the committed v2 recordings are format 1
# and still score, and the gate's output on them is what it was.


def test_the_committed_recordings_are_format_1_and_still_score() -> None:
    formats = {
        json.loads(path.read_text(encoding="utf-8"))["format"] for path in RECORDED.glob("*.json")
    }
    # Non-vacuous: what scored() checks above is format 1. A pin on the committed data
    # (review finding test-8 of #46): recording v2 again, in format 2, changes it here.
    assert formats == {1}
    assert len(scored()) == 42


# Until M1 PR 14, `make evals` scored these recordings, and a test pinned its output line
# for line (17a-1: format 2 changed nothing). Since PR 14 the gate scores prompt v3's
# directory; what it said of v2 (36 of 42, 85.7 %) is EXPECTED above, sample by sample.


def test_the_gate_scores_the_current_version_not_these() -> None:
    # The gate reads recorded/<PROMPT_VERSION>/ (tests/runners/test_eval_gate.py pins
    # that on planted directories); these are another version's.
    assert PROMPT_VERSION != VERSION
    assert evals.SUITE.recorded_dir == "recorded"
