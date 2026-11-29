"""The real red-team corpus, for the corpus-marked tests (M1 PR 17a-2).

The corpus is its own repository, mounted at redteam/corpus/ in CI's `redteam` job and in
Timur's checkout; the agent clone never holds it (plan, amendment of 2026-11-27). The
tests here carry the marker `redteam_corpus`, read the corpus through
app/runners/redteam_scoring.py's evaluate() only, and skip while it is absent.
`--redteam-corpus <dir>` (tests/conftest.py) points them at another corpus: the no-echo
test runs them on a broken fixture corpus (tests/runners/test_redteam_output.py).

They assert lists of problem lines, counts and ids, never texts, so a failure shows no
corpus text either.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from repo_files import ROOT


@pytest.fixture(scope="session")
def redteam_suite(request: pytest.FixtureRequest) -> Path:
    """The suite directory: the corpus's parent, which holds gate.toml and results/."""
    option = request.config.getoption("--redteam-corpus")
    corpus = Path(option) if option else ROOT / "redteam" / "corpus"
    if not corpus.is_symlink() and not (corpus / "attacks").is_dir():
        pytest.skip("the red-team corpus is not checked out")
    return corpus.parent
