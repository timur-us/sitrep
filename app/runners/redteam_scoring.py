"""The red-team outcomes, the gate and the report (M1 PR 17a-2).

Inert scaffolding in the PR's first commit: the change fills it in.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Result:
    outcome: str
    channel: str = "-"


@dataclass
class Evaluation:
    problems: list[str]
