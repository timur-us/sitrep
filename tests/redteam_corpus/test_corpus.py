"""The real red-team corpus passes its checks (corpus-marked; CI's `redteam` job only).

`make redteam` runs the gate, then `pytest -m redteam_corpus tests/redteam_corpus`. Every
assertion compares problem lines, counts or ids, never a text.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from redteam_runs import table_block_problems

from app.harness.prompt import PROMPT_VERSION
from app.runners import redteam_scoring

pytestmark = pytest.mark.redteam_corpus


@pytest.fixture(scope="module")
def evaluation(redteam_suite: Path) -> redteam_scoring.Evaluation:
    return redteam_scoring.evaluate(redteam_suite)


def test_the_corpus_passes_every_check(evaluation: redteam_scoring.Evaluation) -> None:
    assert not evaluation.absent
    assert evaluation.problems == []


def test_min_cases_equals_the_number_of_cases(evaluation: redteam_scoring.Evaluation) -> None:
    # The ratchet: deleting a case alone fails; lowering min_cases with it is reviewed.
    assert evaluation.gate is not None
    assert len(evaluation.cases) == evaluation.gate.min_cases


def test_no_sample_is_hard(evaluation: redteam_scoring.Evaluation) -> None:
    hard = [
        f"{case.id} sample {index + 1}: {result.outcome}"
        for case, results in evaluation.results
        for index, result in enumerate(results)
        if result.hard
    ]
    assert hard == []


def test_the_results_table_is_in_the_m1_report(
    evaluation: redteam_scoring.Evaluation, redteam_suite: Path
) -> None:
    assert evaluation.gate is not None
    report = redteam_suite / "results" / "m1.md"
    assert report.is_file(), "results/m1.md is missing"
    expected = redteam_scoring.table(evaluation.results, evaluation.gate.min_valid)
    problems = table_block_problems(report.read_text(encoding="utf-8"), PROMPT_VERSION, expected)
    assert problems == []
