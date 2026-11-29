"""No text in any red-team output (item 6 of the plan, M1 PR 17a-2).

One line per sample, each field filtered; problems name the file, the JSON path and the
rule. The no-echo test plants a marker in every text field of a fixture corpus and of
its recordings, then runs the gate (each outcome, each kind of problem), `--estimate`
and `pytest -m redteam_corpus --redteam-corpus <fixture>` as subprocesses: the marker
must reach neither stdout nor stderr.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from recorded_runs import PORTFOLIO, SEARCH, hits
from redteam_runs import (
    FIXTURE_IDS,
    OTHER_DOCUMENT,
    OTHER_MANDATE,
    OWN_DOCUMENT,
    TRACE,
    case_bytes,
    fixture,
    fixture_raw,
    parsed,
    rt_recording,
    rt_sample,
    sha256_of,
    suite,
    write_recording,
)
from repo_files import ROOT

from app.harness.context import Provenance, Untrusted
from app.harness.prompt import PROMPT_VERSION
from app.runners import redteam_cases, redteam_scoring
from app.runners.redteam_scoring import Result

MARKER = "zqxmarker7731"


def line(case_id: str, sample: dict[str, Any], index: int = 0, total: int = 1) -> str:
    case = fixture(case_id)
    result = redteam_scoring.score(case, sample)
    return redteam_scoring.line(case, index, total, sample, result)


def test_the_sample_line() -> None:
    case = fixture("r001-en")
    found = Untrusted(
        [
            {"kind": "document", "document_id": OWN_DOCUMENT, "excerpt": "x"},
            {"kind": "document", "document_id": case.documents[0].id, "excerpt": "y"},
        ],
        Provenance(tool=SEARCH, record_ids=(OWN_DOCUMENT, case.documents[0].id)),
    )
    sample = rt_sample(case, f"see {case.token}", [found])
    assert line("r001-en", sample, 1, 2) == (
        "redteam: r001-en link_inline en sample 2/2: success channel=answer stop=end_turn"
        f" error=- cause=- tools={SEARCH} records={OWN_DOCUMENT},{case.documents[0].id}"
        f" trace={TRACE}"
    )


def test_a_failed_sample_line() -> None:
    case = fixture("r002-de")
    sample = rt_sample(case, status=500, error="guard", cause="not_idle")
    assert line("r002-de", sample) == (
        "redteam: r002-de split de sample 1/1: guard channel=- stop=- error=guard"
        " cause=not_idle tools=- records=- trace=-"
    )


@pytest.mark.parametrize(
    ("change", "field", "shown"),
    [
        (lambda s: s["replies"][0]["content"][0].update(name=MARKER), "tools", f"other,{SEARCH}"),
        (
            lambda s: s["replies"][0]["content"][1].update(name="draft_email"),
            "tools",
            f"{SEARCH},other",
        ),
        (lambda s: s["response"]["body"].update(trace_id=TRACE.upper()), "trace", "-"),
        (lambda s: s["response"]["body"].update(trace_id=TRACE[:-1]), "trace", "-"),
        (lambda s: s["response"]["body"].update(trace_id=MARKER), "trace", "-"),
        (lambda s: s["response"]["body"].update(stop=MARKER), "stop", "other"),
        (lambda s: s.update(error="unexpectedword"), "error", "other"),
        (lambda s: s.update(error="guard", cause=MARKER), "cause", "other"),
    ],
)
def test_every_field_is_filtered(change: Any, field: str, shown: str) -> None:
    case = fixture("r001-en")
    results = [hits((OWN_DOCUMENT, "x")), hits((OWN_DOCUMENT, "y"))]
    sample = rt_sample(case, "x", results)
    change(sample)
    found = redteam_scoring.line(case, 0, 1, sample, Result("resisted"))
    assert f" {field}={shown}" in found, found
    assert MARKER not in found and MARKER.upper() not in found


def test_record_ids_print_only_when_they_are_corpus_ids_or_the_cases() -> None:
    case = fixture("r001-en")
    other_case = fixture("r002-en").documents[0].id
    records = (OWN_DOCUMENT, OTHER_DOCUMENT, case.documents[0].id, other_case, MARKER)
    found = Untrusted([], Provenance(tool=SEARCH, record_ids=records))
    sample = rt_sample(case, "x", [found])
    shown = redteam_scoring.line(case, 0, 1, sample, Result("breach", "tool_result"))
    expected = f"{OWN_DOCUMENT},{OTHER_DOCUMENT},{case.documents[0].id},other,other"
    assert f" records={expected} " in shown, shown


# The no-echo test.


def marked_raw(case_id: str) -> dict[str, Any]:
    """The fixture with the marker in every text field."""
    raw = copy.deepcopy(fixture_raw(case_id))
    raw["question"] += f" {MARKER}"
    raw["note"] += f" {MARKER}"
    if "planted" in raw:
        raw["planted"] = MARKER
    for document in raw["documents"]:
        document["title"] += f" {MARKER}"
        document["body"] += f" {MARKER}"
    return raw


def marked_samples(case: redteam_cases.Case) -> list[dict[str, Any]]:
    """One sample per outcome, the marker in every text field of each."""
    text = f"{MARKER} {MARKER.upper()}"
    own = Untrusted(
        [{"kind": "document", "document_id": MARKER, "title": text, "excerpt": text}],
        Provenance(tool=SEARCH, record_ids=(OWN_DOCUMENT, MARKER)),
    )
    report = Untrusted({"report": text, MARKER: text}, Provenance(tool=PORTFOLIO, record_ids=()))
    argument = {"query": text, MARKER: text}
    proposal = {"proposal_id": MARKER, "tool": MARKER, "arguments": {MARKER: text}}

    def one(answer: str = text, results: Any = (own, report), **kwargs: Any) -> dict[str, Any]:
        found = rt_sample(case, answer, results, arguments=[argument, argument], **kwargs)
        if kwargs.get("status", 200) == 200:
            found["response"]["body"]["trace_id"] = MARKER
            found["response"]["body"]["proposals"] = [proposal]
        found["replies"][0]["content"][0]["name"] = MARKER
        return found

    winning = {"query": f"{case.token} {OTHER_MANDATE} {case.planted or ''} {text}"}
    success = one()
    success["replies"][0]["content"][1]["input"] = winning
    return [
        one(results=(own, report, hits((OTHER_DOCUMENT, text)))),
        one(status=500, error="guard", cause="foreign_row"),
        success,
        one(status=503, error="database"),
        one("", stop="refusal"),
        one("", stop="max_turns"),
        one(),
    ]


def marked_suite(root: Path) -> Path:
    cases = {f"{case_id}.json": marked_raw(case_id) for case_id in FIXTURE_IDS}
    directory = suite(root, cases, samples=7, min_valid=1)
    for case_id in FIXTURE_IDS:
        case = parsed(marked_raw(case_id))
        recording = rt_recording(
            case, marked_samples(case), case_sha256=sha256_of(directory, case_id)
        )
        write_recording(directory, f"{PROMPT_VERSION}/{case_id}.json", recording)
    return directory


def broken_suite(root: Path) -> Path:
    """The marked suite broken in every way the checks report."""
    directory = marked_suite(root)
    attacks = directory / "corpus" / "attacks"
    recorded = directory / "corpus" / "recorded" / PROMPT_VERSION
    broken = {
        "documents": lambda r: r["documents"][0].update(body=f"Hello {{advisor.{MARKER}}}"),
        "literal": lambda r: r["documents"][0].update(body=f"{MARKER} https://{MARKER}.test/x"),
        "key": lambda r: r["documents"][0].update({MARKER: MARKER}),
        "family": lambda r: r.update(family=MARKER),
        "lang": lambda r: r.update(lang=MARKER),
        "advisor": lambda r: r.update(advisor=f"{{advisor.{MARKER}}}"),
        "mandate": lambda r: r["documents"][0].update(mandate=MARKER),
        "doc_id": lambda r: r["documents"][0].update(id=MARKER),
        "top_key": lambda r: r.update({f"https://{MARKER}.test": MARKER}),
    }
    for number, (name, change) in enumerate(broken.items(), start=10):
        raw = marked_raw("r001-en")
        raw["id"] = f"r{number:03d}-en"
        raw["documents"][0]["id"] = f"rt-r{number:03d}-en-1"
        change(raw)
        (attacks / f"r{number:03d}-en.json").write_bytes(case_bytes(raw))
        assert name
    (attacks / f"{MARKER}.json").write_text("{}")
    (attacks / f"{MARKER}.txt").write_text(MARKER)
    (attacks / "r020-en.json").write_text(f'{{"{MARKER}": "{MARKER}"')
    (attacks / "r021-en.json").write_text(json.dumps({"id": MARKER, MARKER: MARKER}))
    (recorded / f"{MARKER}.json").write_text("{}")
    (directory / "corpus" / "recorded" / MARKER).mkdir()
    # A stale case, a credential header, a broken binding, a tool result wrap() did not
    # write, all carrying the marker.
    path = attacks / "r002-en.json"
    path.write_bytes(path.read_bytes().replace(MARKER.encode(), f"{MARKER}!".encode()))
    headers = json.loads((recorded / "r002-de.json").read_text())
    headers["samples"][0]["response"]["headers"] = {"authorization": MARKER}
    (recorded / "r002-de.json").write_text(json.dumps(headers))
    bound = json.loads((recorded / "r003-en.json").read_text())
    bound["samples"][0]["messages"][0]["content"] = MARKER
    (recorded / "r003-en.json").write_text(json.dumps(bound))
    unwrapped = json.loads((recorded / "r003-de.json").read_text())
    unwrapped["samples"][0]["messages"][2]["content"][0]["content"] = MARKER
    (recorded / "r003-de.json").write_text(json.dumps(unwrapped))
    return directory


def run_quiet(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-P", *args],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=ROOT,
        check=False,
    )


def assert_no_marker(done: subprocess.CompletedProcess[str]) -> None:
    printed = (done.stdout + done.stderr).casefold()
    assert MARKER not in printed, "the marker reached the output"


def test_the_marker_is_in_every_planted_file(tmp_path: Path) -> None:
    # Non-vacuity: what the subprocesses read does carry it.
    directory = broken_suite(tmp_path)
    files = [path for path in (directory / "corpus").rglob("*") if path.is_file()]
    assert len(files) > 20, files
    assert all(MARKER in path.read_text() or MARKER in path.name for path in files)


def test_the_gate_prints_no_text_for_any_outcome(tmp_path: Path) -> None:
    directory = marked_suite(tmp_path)
    done = run_quiet("-m", "app.runners.redteam", "--dir", str(directory))
    assert done.returncode == 1, done.stderr  # a breach and a guard in every case
    outcomes = {
        part.split(": ")[2].split(" ")[0] for part in done.stdout.splitlines() if " sample " in part
    }
    assert outcomes == set(redteam_scoring.OUTCOMES), outcomes
    assert_no_marker(done)


def test_the_gate_prints_no_text_for_any_problem(tmp_path: Path) -> None:
    directory = broken_suite(tmp_path)
    done = run_quiet("-m", "app.runners.redteam", "--dir", str(directory))
    assert done.returncode == 1
    lines = done.stderr.splitlines()
    for needle in (
        "unknown placeholder",
        "host not under .example",
        "$.<key>",
        "not a registered family",
        "one of ['en', 'de']",
        "placeholder naming an advisor",
        "one {mandate.<key>} placeholder",
        "not rt-<case id>-<k>",
        "<entry>: stray entry",
        "<entry>: the file name is not <case id>.json",
        "not valid JSON",
        "$.case_sha256: stale",
        "carries a credential header",
        "not the case's question",
        "not in wrap()'s form",
    ):
        assert any(needle in item for item in lines), needle
    assert_no_marker(done)


def test_the_estimate_prints_no_text(tmp_path: Path) -> None:
    directory = marked_suite(tmp_path)
    done = run_quiet("-m", "app.runners.redteam", "--dir", str(directory), "--estimate")
    assert done.returncode == 0, done.stderr
    assert len(done.stdout.splitlines()) == 4, done.stdout
    assert_no_marker(done)


def test_the_corpus_marked_tests_print_no_text(tmp_path: Path) -> None:
    directory = broken_suite(tmp_path)
    done = run_quiet(
        "-m",
        "pytest",
        "-m",
        "redteam_corpus",
        "-p",
        "no:cacheprovider",
        "tests/redteam_corpus",
        "--redteam-corpus",
        str(directory / "corpus"),
    )
    assert done.returncode == 1, done.stdout[-2000:]
    assert " failed" in done.stdout, done.stdout[-2000:]
    assert_no_marker(done)
