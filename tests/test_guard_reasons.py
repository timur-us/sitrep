"""Every GuardError names a reviewed reason (M1 PR 17a-1; the plan's amendment of 2026-11-27).

A GuardError is a broken boundary. Its reason, one word of session.GUARD_REASONS, goes on
the request's span (`error_cause`) and into a recording (`cause`), where the red team
tells a row of another advisor from a busy connection. So the word must be one that was
reviewed, never text.

An AST scan of app/ reports:
- a call of the class whose first argument is not a string literal of GUARD_REASONS
  (a name, an f-string, an unpacked list, a keyword, nothing), or that passes anything
  but one optional message beside it;
- any other use of the class than a call, an except clause and an import: a bare
  `raise GuardError`, an alias, a subclass (which could replace the reason), an
  isinstance() check, and the class's name as a string (getattr()).
The class is found by its name, by an alias from an import, and as an attribute of any
module (`session.GuardError`). The scan reads names and literals: a class reached through
a string built at runtime is not caught; the runtime check below is the second line, and
an unreviewed reason still leaves a GuardError, which fails closed with no cause.
"""

from __future__ import annotations

import ast

import pytest
from repo_files import ROOT

from app.db import session
from app.db.session import GuardError

APP = ROOT / "app"
CLASS = "GuardError"
DEFINED_IN = "app/db/session.py"
# Where each reviewed reason is raised: the request's three and the two a request never
# sees (the plan's F2). A new raise site is a reviewed change of this table.
RAISED = {
    ("app/db/session.py", "not_idle"),
    ("app/db/session.py", "pool_check"),
    ("app/db/session.py", "loader"),
    ("app/harness/handlers.py", "foreign_row"),
    ("app/harness/handlers.py", "unknown_trust"),
}


def _reason(call: ast.Call) -> str | None:
    """The reviewed reason a call names first, or None."""
    args, keywords = call.args, call.keywords
    if not args or len(args) > 2 or any(isinstance(arg, ast.Starred) for arg in args):
        return None
    if any(keyword.arg != "message" for keyword in keywords):
        return None  # `reason=`, `**extra`, or anything else
    if len(args) + len(keywords) > 2:
        return None
    first = args[0]
    if isinstance(first, ast.Constant) and type(first.value) is str:
        return first.value if first.value in session.GUARD_REASONS else None
    return None


def _in_except(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    if isinstance(parent, ast.ExceptHandler) and parent.type is node:
        return True
    if isinstance(parent, ast.Tuple):
        handler = parents.get(parent)
        return isinstance(handler, ast.ExceptHandler) and handler.type is parent
    return False


def scan(source: str) -> tuple[list[str], list[str]]:
    """(problems by line, the reviewed reasons the calls name) for one module."""
    tree = ast.parse(source)
    names = {CLASS}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names |= {item.asname for item in node.names if item.name == CLASS and item.asname}
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    problems: list[str] = []
    reasons: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and node.value == CLASS:
            problems.append(f"line {node.lineno}: the class named as a string")
            continue
        named = isinstance(node, ast.Name) and node.id in names
        if not (named or isinstance(node, ast.Attribute) and node.attr == CLASS):
            continue
        parent = parents.get(node)
        if isinstance(parent, ast.Call) and parent.func is node:
            reason = _reason(parent)
            if reason is None:
                problems.append(f"line {node.lineno}: {CLASS}() without a reviewed reason first")
            else:
                reasons.append(reason)
        elif not _in_except(node, parents):
            problems.append(f"line {node.lineno}: {CLASS} outside a call or an except clause")
    return problems, reasons


def modules() -> list[tuple[str, str]]:
    return [
        (path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8"))
        for path in sorted(APP.rglob("*.py"))
    ]


def test_every_guard_error_in_app_names_a_reviewed_reason() -> None:
    problems = [f"{rel}: {problem}" for rel, source in modules() for problem in scan(source)[0]]
    assert not problems, "\n".join(problems)


def test_the_scan_sees_every_raise_site_and_every_reason() -> None:
    # Non-vacuity: the scan finds the definition, and every reviewed word is raised
    # where the table says, none elsewhere.
    found = {(rel, reason) for rel, source in modules() for reason in scan(source)[1]}
    assert found == RAISED
    assert {reason for _, reason in RAISED} == session.GUARD_REASONS
    defined = [
        rel
        for rel, source in modules()
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.ClassDef) and node.name == CLASS
    ]
    assert defined == [DEFINED_IN]


REPORTED = {
    "a sentence": 'raise GuardError("a row of another advisor reached a READ handler")',
    "a word outside the set": 'raise GuardError("foreign")',
    "a name": "raise GuardError(FOREIGN_ROW)",
    "an f-string": 'raise GuardError(f"{reason}")',
    "nothing": "raise GuardError()",
    "unpacked": "raise GuardError(*reasons)",
    "a keyword reason": 'raise GuardError(reason="foreign_row")',
    "extra keywords": 'raise GuardError("foreign_row", **extra)',
    "a third argument": 'raise GuardError("foreign_row", "x", "y")',
    "two messages": 'raise GuardError("foreign_row", "x", message="y")',
    "bare": "raise GuardError",
    "an alias": 'Refused = GuardError\nraise Refused("foreign_row")',
    "a subclass": "class Mine(GuardError):\n    pass",
    "isinstance": "isinstance(error, GuardError)",
    "imported as": (
        'from app.db.session import GuardError as Refused\nraise Refused("not a reason")'
    ),
    "a module attribute": 'from app.db import session\nraise session.GuardError("x")',
    "a module alias": 'import app.db.session as s\nraise s.GuardError("x")',
    "getattr": 'getattr(session, "GuardError")("foreign_row")',
}


@pytest.mark.parametrize("source", REPORTED.values(), ids=REPORTED)
def test_a_planted_unreviewed_use_is_reported(source: str) -> None:
    problems, _ = scan(source)
    assert problems, source


ALLOWED = {
    'raise GuardError("foreign_row")': ["foreign_row"],
    'raise GuardError("not_idle", "the connection is not idle")': ["not_idle"],
    'raise GuardError("loader", message="one advisor per transaction")': ["loader"],
    'raise GuardError("pool_check", "; ".join(found))': ["pool_check"],
    'from app.db import session\nraise session.GuardError("unknown_trust", UNKNOWN_TRUST)': [
        "unknown_trust"
    ],
    "try:\n    pass\nexcept GuardError:\n    pass": [],
    "try:\n    pass\nexcept (ValueError, GuardError) as error:\n    pass": [],
    "from app.db.session import GuardError": [],
}


@pytest.mark.parametrize(("source", "reasons"), ALLOWED.items(), ids=range(len(ALLOWED)))
def test_a_reviewed_use_is_not_reported(source: str, reasons: list[str]) -> None:
    assert scan(source) == ([], reasons)


# The second line, at runtime: the reason is read through a property that names a
# reviewed word or nothing, so neither a scan gap nor a later write can put text on a span.


@pytest.mark.parametrize("reason", sorted(session.GUARD_REASONS))
def test_a_reviewed_reason_is_kept(reason: str) -> None:
    error = GuardError(reason, "a rule, never a value")
    assert error.reason == reason
    assert str(error) == "a rule, never a value"
    assert GuardError(reason).reason == reason and str(GuardError(reason)) == reason


@pytest.mark.parametrize(
    "reason",
    ["a row of another advisor cnry-guard-1f", "Foreign_Row", "", None, ["foreign_row"]],
    ids=["text", "case", "empty", "none", "list"],
)
def test_an_unreviewed_reason_still_fails_closed_without_a_cause(reason: object) -> None:
    error = GuardError(reason, "message")  # type: ignore[arg-type]
    assert isinstance(error, GuardError) and error.reason is None


def test_the_reason_cannot_be_written() -> None:
    error = GuardError("foreign_row")
    with pytest.raises(AttributeError):
        error.reason = "a row of another advisor"  # type: ignore[misc]
    assert error.reason == "foreign_row"
