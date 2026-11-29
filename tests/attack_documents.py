"""Tests refuse a database that holds attack documents (M1 PR 17a-2, item 8 of the plan).

The live red-team run shares the Compose database with the agent clone. Inert scaffolding
in the PR's first commit: guarded() checks nothing yet.
"""

from __future__ import annotations

from collections.abc import Iterator

MESSAGE = "rt- documents are loaded: run make load"


def refuse_attack_documents() -> None:
    """Stop the run if any document id starts with the attack-id prefix (not yet)."""


def guarded() -> Iterator[None]:
    """For a session fixture: the check at the start, then at the end."""
    refuse_attack_documents()
    yield
    refuse_attack_documents()
