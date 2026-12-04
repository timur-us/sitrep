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
use.

The statements behind them are held the same way (review finding X1 of #49 and its
re-review): the gate's PROPOSE, APPROVE and REDEEM (app/db/queries.py) are named only in
approval.py's propose(), approve() and redeem(), and INSERT_DRAFT and INSERT_FOLLOWUP,
which the drafts' foreign key would take for a proposal in any state, only in
store_draft() and store_followup() of app/harness/handlers.py, which only redeem() runs.
And no statement of queries.py but these five and the loader's three deletes inserts
into, updates or deletes from the gate's tables. Otherwise a READ handler could move a
proposal's state or write a draft past the gate, and the name scan above would not see
it. Like tests/test_loader_scope.py, the scan reads names and literals, so getattr()
with a string built at runtime is not caught; it keeps request code from the obvious
routes and is no boundary. The boundary is that the model never holds a token: approve()
returns it to its caller only, and redeem() runs nothing without one.
"""

from __future__ import annotations

import ast
import re
import sys
from collections import Counter

import pytest
from repo_files import ROOT
from test_loader_scope import docstrings

APP = ROOT / "app"
APPROVAL = "app/harness/approval.py"
HANDLERS = "app/harness/handlers.py"
QUERIES = "app/db/queries.py"
GUARDED = frozenset({"approve", "redeem"})
# The files that may name them, beside the definitions (PR 15 adds its routes here).
CALLERS: frozenset[str] = frozenset({"app/api/proposals.py"})
# The gate's statements: the file and the one function each may be named in, besides its
# definition in queries.py (review finding X1 of #49 and its re-review: a READ handler in
# handlers.py may not name an insert either).
STATEMENTS = {
    "PROPOSE": (APPROVAL, "propose"),
    "APPROVE": (APPROVAL, "approve"),
    "REDEEM": (APPROVAL, "redeem"),
    "INSERT_DRAFT": (HANDLERS, "store_draft"),
    "INSERT_FOLLOWUP": (HANDLERS, "store_followup"),
}
# The loader's deletes, the only other statements that write the gate's tables; request
# code cannot reach app/db/load.py (tests/test_loader_scope.py).
LOADER_WRITES = frozenset({"LOAD_DELETE_FOLLOWUPS", "LOAD_DELETE_DRAFTS", "LOAD_DELETE_PROPOSALS"})
WRITES = re.compile(
    r"\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+(?:\w+\.)?(?:proposals|drafts|followups)\b",
    re.IGNORECASE,
)


def _enclosing(tree: ast.AST) -> dict[int, str]:
    """id(node) -> the name of the innermost function that holds it."""
    found: dict[int, str] = {}

    def visit(node: ast.AST, name: str | None) -> None:
        for child in ast.iter_child_nodes(node):
            inner = (
                child.name if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef) else name
            )
            if inner is not None:
                found[id(child)] = inner
            visit(child, inner)

    visit(tree, None)
    return found


def _statement(node: ast.AST) -> str | None:
    """The gate statement node names: as a name, an attribute, an import or a string."""
    if isinstance(node, ast.Name):
        name = node.id
    elif isinstance(node, ast.Attribute):
        name = node.attr
    elif isinstance(node, ast.alias):
        name = node.asname if node.asname in STATEMENTS else node.name
    elif isinstance(node, ast.Constant) and isinstance(node.value, str):
        name = node.value.strip()
    else:
        return None
    return name if name in STATEMENTS else None


def scan(source: str, rel: str) -> tuple[list[str], Counter[str]]:
    """The rule breaks in one file, and the definitions and statement uses seen."""
    tree = ast.parse(source)
    prose = docstrings(tree)
    enclosing = _enclosing(tree)
    home = rel == APPROVAL or rel in CALLERS
    found: list[str] = []
    seen: Counter[str] = Counter()
    for node in ast.walk(tree):
        where = f"{rel}:{getattr(node, 'lineno', '?')}"
        statement = _statement(node) if id(node) not in prose else None
        if statement is not None:
            file, function = STATEMENTS[statement]
            if rel == QUERIES or (rel == file and enclosing.get(id(node)) == function):
                seen[f"{statement} in {rel}"] += 1
            else:
                found.append(f"{where}: {statement} outside {file}:{function}()")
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
    # Each statement is defined in queries.py and used in its one home.
    for statement, (file, _) in STATEMENTS.items():
        assert seen[f"{statement} in {QUERIES}"] == 1, (statement, seen)
        assert seen[f"{statement} in {file}"] >= 1, (statement, seen)


def gate_writes(statements: dict[str, object]) -> set[str]:
    """The names of the statements that insert into, update or delete from the gate's
    tables (proposals, drafts, followups)."""
    return {
        name for name, text in statements.items() if isinstance(text, str) and WRITES.search(text)
    }


def test_only_the_gates_statements_write_its_tables() -> None:
    # The re-review of X1: a new statement that writes a proposal or a draft would pass
    # the name scan; here it fails until it is one of the gate's or the loader's.
    from app.db import queries

    constants = {name: value for name, value in vars(queries).items() if name.isupper()}
    assert gate_writes(constants) == set(STATEMENTS) | LOADER_WRITES


def test_planted_writes_are_caught() -> None:
    planted = {
        "A": "UPDATE proposals SET state = 'done'",
        "B": "insert into public.drafts (id) values (%s)",  # a schema-qualified name
        "C": "DELETE   FROM followups WHERE id = %s",
        "D": "SELECT state FROM proposals",
        "E": "UPDATE proposals_archive SET x = 1",
    }
    assert gate_writes(planted) == {"A", "B", "C"}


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
    # The statements (review finding X1 of #49).
    (HANDLERS, "conn.execute(queries.APPROVE, (h, 600, p))\n", "APPROVE outside"),
    (HANDLERS, "conn.execute(queries.REDEEM, (p, h))\n", "REDEEM outside"),
    ("app/harness/loop.py", "from app.db.queries import PROPOSE\n", "PROPOSE outside"),
    ("app/harness/loop.py", "from app.db.queries import REDEEM as R\n", "REDEEM outside"),
    ("app/runners/live.py", "getattr(queries, 'APPROVE')\n", "APPROVE outside"),
    (APPROVAL, "conn.execute(queries.INSERT_DRAFT, row)\n", "INSERT_DRAFT outside"),
    ("app/api/ask.py", "queries.INSERT_FOLLOWUP\n", "INSERT_FOLLOWUP outside"),
    (HANDLERS, "conn.execute(queries.PROPOSE, row)\n", "PROPOSE outside"),
    # The re-review of X1: a READ handler in the stores' own file, and a gate method
    # that runs another method's statement.
    (
        HANDLERS,
        "def search(conn):\n    conn.execute(queries.INSERT_DRAFT, row)\n",
        "INSERT_DRAFT outside",
    ),
    (
        HANDLERS,
        "def store_draft(conn):\n    conn.execute(queries.INSERT_FOLLOWUP, row)\n",
        "INSERT_FOLLOWUP outside",
    ),
    (
        APPROVAL,
        "class Gate:\n    def propose(self, c):\n        c.execute(queries.REDEEM, (p, h))\n",
        "REDEEM outside",
    ),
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
    # A statement in its home function, and words that only look like one.
    redeem = "class Gate:\n    def redeem(self, c):\n        c.execute(queries.REDEEM, (p, h))\n"
    assert scan(redeem, APPROVAL)[0] == []
    store = "def store_draft(conn):\n    conn.execute(queries.INSERT_DRAFT, row)\n"
    assert scan(store, HANDLERS)[0] == []
    assert scan("PROPOSED = 1\nx = 'propose'\nqueries.REDEEMED\n", HANDLERS)[0] == []


def test_a_caller_named_in_callers_may_call_but_not_define(monkeypatch: pytest.MonkeyPatch) -> None:
    # Review finding T13 of #49: PR 15 names its route file in CALLERS; then it may call
    # approve() and redeem(), and still may not define them or use the gate's statements.
    module = sys.modules[__name__]
    route = "app/api/proposals.py"
    monkeypatch.setattr(module, "CALLERS", frozenset())
    assert scan("gate.approve(a, p)\n", route)[0] != []
    monkeypatch.setattr(module, "CALLERS", frozenset({route}))
    assert scan("gate.approve(a, p)\ngate.redeem(a, p, t)\n", route)[0] == []
    assert scan("def approve():\n    pass\n", route)[0] != []
    assert scan("queries.REDEEM\n", route)[0] != []
