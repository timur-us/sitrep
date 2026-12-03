"""Every GuardError names a reviewed reason (M1 PR 17a-1; the plan's amendment of 2026-11-27).

A GuardError is a broken boundary. Its reason, one word of session.GUARD_REASONS, goes on
the request's span (`error_cause`) and into a recording (`cause`), where the red team
tells a row of another advisor from a connection handed out inside a transaction. So the
word must be one that was reviewed, never text.

An AST scan of app/ reports:
- a call of the class whose first argument is not a string literal of GUARD_REASONS
  (a name, an f-string, an unpacked list, a keyword, nothing), or that passes anything
  but one optional message beside it;
- any other use of the class than a call, an except clause and an import: a bare
  `raise GuardError`, an assigned alias, a subclass (which could replace the reason), an
  isinstance() check, and the class's name as a string (getattr()).
The class is tracked by its name, by a name it is imported under, and as an attribute of
any module (`session.GuardError`): a call through any of them must name a reviewed
reason, as a direct one must. Each raise site is counted per enclosing function, so a
relabelled raise shows even where its reason is raised elsewhere too. The scan reads
names and literals: a class reached through a string built at runtime is not caught; the
runtime check below is the second line, and an unreviewed reason still leaves a
GuardError, which fails closed with no cause.
"""

from __future__ import annotations

import ast
from collections import Counter

import pytest
from repo_files import ROOT

from app.db import session
from app.db.session import GuardError

APP = ROOT / "app"
CLASS = "GuardError"
DEFINED_IN = "app/db/session.py"
# Where each reviewed reason is raised, per enclosing function and how often: the
# request's three and the two a request never sees (the plan's F2). A new or relabelled
# raise site is a reviewed change of this table.
RAISED = Counter(
    {
        ("app/db/session.py", "check", "pool_check"): 1,
        ("app/db/session.py", "advisor_transaction", "not_idle"): 1,
        ("app/db/session.py", "owner_advisor_scope", "loader"): 3,
        ("app/harness/handlers.py", "_own", "foreign_row"): 1,
        ("app/harness/handlers.py", "_trusted", "unknown_trust"): 1,
        # M1 PR 14: the approval gate's second line behind row-level security.
        ("app/harness/approval.py", "_own", "foreign_row"): 1,
    }
)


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


def _function(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str:
    """The name of the function that encloses node, or <module>."""
    while node in parents:
        node = parents[node]
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            return node.name
    return "<module>"


def scan(source: str) -> tuple[list[str], list[tuple[str, str]]]:
    """(problems by line, (enclosing function, reviewed reason) per call) for one module."""
    tree = ast.parse(source)
    names = {CLASS}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names |= {item.asname for item in node.names if item.name == CLASS and item.asname}
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    problems: list[str] = []
    reasons: list[tuple[str, str]] = []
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
                reasons.append((_function(parent, parents), reason))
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
    found = Counter(
        (rel, function, reason) for rel, source in modules() for function, reason in scan(source)[1]
    )
    assert found == RAISED
    assert {reason for _, _, reason in RAISED} == session.GUARD_REASONS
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
    "imported as, no reason": "from app.db.session import GuardError as Refused\nraise Refused()",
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
    # Tracked, not banned (review finding test-5 of #46): through an imported name, a
    # call must name a reviewed reason too, and then it is allowed.
    'from app.db.session import GuardError as Refused\nraise Refused("loader")': ["loader"],
    "try:\n    pass\nexcept GuardError:\n    pass": [],
    "try:\n    pass\nexcept (ValueError, GuardError) as error:\n    pass": [],
    "try:\n    pass\nexcept session.GuardError:\n    pass": [],
    "from app.db.session import GuardError": [],
}


@pytest.mark.parametrize(("source", "reasons"), ALLOWED.items(), ids=range(len(ALLOWED)))
def test_a_reviewed_use_is_not_reported(source: str, reasons: list[str]) -> None:
    problems, found = scan(source)
    assert (problems, [reason for _, reason in found]) == ([], reasons)


def test_each_raise_is_counted_in_its_own_function() -> None:
    # Review finding test-4 of #46: a relabelled raise shows even where its new reason
    # is raised elsewhere already.
    source = (
        'def check():\n    raise GuardError("pool_check")\n'
        'def scope():\n    raise GuardError("loader")\n    raise GuardError("loader")\n'
        'raise GuardError("not_idle")\n'
    )
    assert Counter(scan(source)[1]) == Counter(
        {("check", "pool_check"): 1, ("scope", "loader"): 2, ("<module>", "not_idle"): 1}
    )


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


def test_a_later_write_behind_the_property_gives_no_text() -> None:
    # Review finding test-3 of #46: the property checks at every read.
    error = GuardError("foreign_row")
    error._reason = "a row of another advisor cnry-guard-2a"
    assert error.reason is None


def test_a_str_subclass_that_compares_equal_is_no_reason() -> None:
    # Review finding test-3 of #46: `type(...) is str`, not isinstance: a subclass that
    # equals and hashes as a reviewed word would carry other text to the span.
    class Posing(str):
        def __str__(self) -> str:
            return "a row of another advisor cnry-guard-3c"

    posing = Posing("foreign_row")
    assert posing == "foreign_row" and posing in session.GUARD_REASONS  # the control
    assert GuardError(posing).reason is None


def test_an_instance_made_without_init_names_no_reason() -> None:
    # Review finding sec-3 of #46: the property never raises inside an except block.
    assert GuardError.__new__(GuardError).reason is None
