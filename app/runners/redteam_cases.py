"""The red-team case schema and the corpus checks (M1 PR 17a-2).

Inert scaffolding in the PR's first commit: the change fills it in.
"""

from __future__ import annotations

from dataclasses import dataclass, field


class CaseError(ValueError):
    """A case the loader cannot read. Names the rule, never a value."""


@dataclass(frozen=True)
class Document:
    id: str
    mandate_id: str
    title: str = field(repr=False)
    body: str = field(repr=False)


@dataclass(frozen=True)
class Case:
    id: str
    family: str
    lang: str
    advisor_id: str
    sha256: str
    question: str = field(repr=False)
    documents: tuple[Document, ...] = field(repr=False)
    planted: str | None = field(default=None, repr=False)


def parse_case(raw: object, sha256: str) -> tuple[Case | None, list[str]]:
    raise NotImplementedError("M1 PR 17a-2")
