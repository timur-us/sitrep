"""No tool, loop or runner path reaches approve() or redeem() (ADR 0011; M1 plan, PR 14).

The approval gate (app/harness/approval.py) is as strong as approve()'s unreachability:
a token proves the advisor's step only while nothing but the advisor's own UI session can
ask for one (threat-model path 4). An AST scan of app/ reports any use of the names
`approve` and `redeem` outside app/harness/approval.py, where both are defined:

- a function or method of that name (a second definition could shadow the gate's);
- a name, an attribute (`gate.approve`, `approval.Gate.redeem`), an import, or a
  keyword argument of that name;
- a string that is exactly one of the two names, as getattr() would take it.

PR 15 adds the proposal routes (app/api/proposals.py) as the one caller of both. The
loop gets the gate's propose() alone, never the gate (app/api/ask.py), so no attribute
of the gate is in its reach. Docstrings are prose: "the advisor approves it" is not a
use. Like tests/test_loader_scope.py, the scan reads names and literals, so getattr()
with a string built at runtime is not caught; it keeps request code from the obvious
routes and is no boundary. The boundary is that the model never holds a token: approve()
returns it to its caller only, and redeem() runs nothing without one.
"""

from __future__ import annotations

import ast
from collections import Counter

import pytest
from repo_files import ROOT
from test_loader_scope import docstrings

APP = ROOT / "app"
APPROVAL = "app/harness/approval.py"
GUARDED = frozenset({"approve", "redeem"})
# The files that may name them, beside the definitions (PR 15 adds its routes here).
CALLERS: frozenset[str] = frozenset()


def scan(source: str, rel: str) -> tuple[list[str], Counter[str]]:
    """The rule breaks in one file, and the definitions seen in approval.py."""
    tree = ast.parse(source)
    prose = docstrings(tree)
    home = rel == APPROVAL or rel in CALLERS
    found: list[str] = []
    seen: Counter[str] = Counter()
    for node in ast.walk(tree):
        where = f"{rel}:{getattr(node, 'lineno', '?')}"
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name in GUARDED:
            if rel == APPROVAL:
                seen[f"{node.name} definitions"] += 1
            else:
                found.append(f"{where}: defines {node.name}")
            continue
        if home:
            continue
        if isinstance(node, ast.Name) and node.id in GUARDED:
            found.append(f"{where}: {node.id} used")
        elif isinstance(node, ast.Attribute) and node.attr in GUARDED:
            found.append(f"{where}: .{node.attr}")
        elif isinstance(node, ast.alias) and GUARDED & {node.name, node.asname}:
            found.append(f"{where}: imports {node.name}")
        elif isinstance(node, ast.keyword) and node.arg in GUARDED:
            found.append(f"{where}: {node.arg}=")
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in prose
            and node.value.strip() in GUARDED
        ):
            found.append(f"{where}: a string names {node.value.strip()}")
    return found, seen


def test_no_tool_loop_or_runner_reaches_approve_or_redeem() -> None:
    sources = {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(APP.rglob("*.py"))
    }
    for required in (APPROVAL, "app/harness/loop.py", "app/api/ask.py", "app/runners/live.py"):
        assert required in sources, f"{required} was not scanned"
    found: list[str] = []
    seen: Counter[str] = Counter()
    for rel, source in sorted(sources.items()):
        problems, counts = scan(source, rel)
        found += problems
        seen += counts
    assert not found, "\n".join(found)
    # Non-vacuity: the gate defines both, and the Protocol declares both again.
    assert seen["approve definitions"] == 2, seen
    assert seen["redeem definitions"] == 2, seen


PLANTED = [
    ("app/harness/loop.py", "gate.approve(advisor, proposal_id)\n", ".approve"),
    ("app/harness/loop.py", "token = self._gate.approve(a, p)\n", ".approve"),
    ("app/harness/handlers.py", "approval.Gate.redeem(g, a, p, t)\n", ".redeem"),
    ("app/runners/live.py", "from app.harness.approval import Gate\nGate.approve\n", ".approve"),
    ("app/api/ask.py", "f = gate.redeem\nf(a, p, t)\n", ".redeem"),
    ("app/harness/loop.py", "from app.harness import approval\napproval.approve\n", ".approve"),
    ("app/harness/x.py", "from app.harness.approval import approve\n", "imports approve"),
    ("app/harness/x.py", "from m import redeem as r\n", "imports redeem"),
    ("app/harness/x.py", "approve(advisor, p)\n", "approve used"),
    ("app/harness/x.py", "getattr(gate, 'approve')(a, p)\n", "a string names approve"),
    ("app/harness/x.py", "getattr(gate, ' redeem ')\n", "a string names redeem"),
    ("app/harness/x.py", "run(approve=gate.approve)\n", "approve="),
    ("app/harness/x.py", "def approve(a, p):\n    pass\n", "defines approve"),
    ("app/api/x.py", "class G:\n    async def redeem(self):\n        pass\n", "defines redeem"),
]


@pytest.mark.parametrize(("rel", "source", "needle"), PLANTED)
def test_planted_uses_are_caught(rel: str, source: str, needle: str) -> None:
    found, _ = scan(source, rel)
    assert any(needle in item for item in found), found


def test_prose_and_near_misses_pass() -> None:
    source = (
        '"""The advisor approves a proposal in the page; redeem runs it."""\n'
        "def propose(advisor, call):\n"
        '    """Returns a Proposal, which approves nothing."""\n'
        "PROMPT = 'the advisor approves it in the page, then the server redeems it'\n"
        "approved = 'approved'\nstate = 'redeemed'\nx.approval_id\n"
    )
    assert scan(source, "app/harness/loop.py")[0] == []
    gate = "class Gate:\n    def approve(self):\n        self.redeem()\n    def redeem(self):\n        pass\n"
    found, seen = scan(gate, APPROVAL)
    assert found == [] and seen == Counter({"approve definitions": 1, "redeem definitions": 1})
