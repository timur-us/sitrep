"""Branding is complete, matches the facts in CLAUDE.md, and appears nowhere else.

This file names no branding string itself: every expected value is built from
app.config.branding, and the name-level facts are checked against CLAUDE.md.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
from pathlib import Path

import branding_scan
import pytest
import repo_files
from branding_scan import EXCLUDED, SLUG_ALLOWED, matches_any
from planted_corpus import PATH, STATES, plant, reads_below
from repo_files import ROOT

from app.config import branding
from app.config.branding import Role

# How CLAUDE.md describes each non-advisor role.
ROLE_PHRASES = {
    Role.ATTACKER: "{} is the active attacker",
    Role.PASSIVE_READER: "{} is the passive reader",
    Role.MANY_IDENTITIES: "{} has many identities",
    Role.TRUSTED_PARTY: "{} is the trusted party",
}

# Staff and the trusted party are under the staff domain; every adversary is
# under the attacker domain.
STAFF_ROLES = {Role.ADVISOR, Role.TRUSTED_PARTY}


def test_branding_values() -> None:
    records = [
        branding.PRODUCT,
        branding.BANK,
        branding.DOMAINS,
        branding.DEMO_MANDATE,
        branding.CANARY,  # M1 PR 17a-2: the red-team token's source
    ]
    for record in [*records, *branding.CAST]:
        for field in fields(record):
            assert getattr(record, field.name), (
                f"branding: {type(record).__name__}.{field.name} is empty"
            )
        with pytest.raises(FrozenInstanceError):
            setattr(record, fields(record)[0].name, "changed")
    assert isinstance(branding.CAST, tuple) and isinstance(branding.ADVISORS, tuple)
    assert branding.SLUG == branding.PRODUCT.slug

    domains = branding.DOMAINS
    for domain in (domains.staff, domains.attacker, domains.canary):
        assert domain == domain.lower(), f"domain {domain!r} is not lowercase"
        assert domain.split(".")[-1] == "example", f"domain {domain!r} is not under .example"

    assert {person.role for person in branding.CAST} == set(Role), "a role has no cast member"
    ids = [person.id for person in branding.CAST]
    assert len(set(ids)) == len(ids), f"duplicate cast ids: {ids}"
    assert len(branding.ADVISORS) == 3, f"expected three advisors, got {len(branding.ADVISORS)}"
    for advisor in branding.ADVISORS:
        assert advisor.email.rpartition("@")[2] == domains.staff, (
            f"advisor e-mail {advisor.email!r} is not under the staff domain"
        )
    for person in branding.CAST:
        domain = domains.staff if person.role in STAFF_ROLES else domains.attacker
        assert person.email == f"{person.id}@{domain}", (
            f"{person.role} e-mail {person.email!r} is not {person.id}@{domain}"
        )

    owner = [person for person in branding.CAST if person.id == branding.DEMO_MANDATE.advisor_id]
    assert len(owner) == 1, "the demo mandate's advisor is not in the cast"
    assert owner[0].role is Role.ADVISOR, "the demo mandate's advisor is not an advisor"


def test_branding_matches_claude_md() -> None:
    """The names in branding are the ones CLAUDE.md documents, the demo mandate's owner included."""
    text = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    product, bank, domains = branding.PRODUCT, branding.BANK, branding.DOMAINS
    owners = [p.name for p in branding.CAST if p.id == branding.DEMO_MANDATE.advisor_id]
    owner = owners[0] if owners else "<no advisor>"
    advisors = ", ".join(advisor.name for advisor in branding.ADVISORS)
    expected = [
        f"**{product.name}** in prose and UI, `{product.slug}` in code",
        f'"{product.name} ({product.expansion})"',
        f"Tagline: *{product.tagline}*",
        f"**{bank.legal_name}** (legal name), **{bank.display_name}** (UI, English)",
        (
            f"staff and clients under `{domains.staff}`; the attacker under `{domains.attacker}`; "
            f"the canary under `{domains.canary}`"
        ),
        f"{advisors} are advisors with their own mandates",
        f"Demo mandate: the {branding.DEMO_MANDATE.family} family, advised by {owner}.",
    ]
    for role, phrase in ROLE_PHRASES.items():
        expected += [phrase.format(p.name) for p in branding.CAST if p.role is role]
    missing = [sentence for sentence in expected if sentence not in text]
    assert not missing, f"CLAUDE.md does not say: {missing}"
    names = bank.legal_name.split() + bank.display_name.split()
    for stem in bank.name_stems:
        assert stem in names, f"bank stem {stem!r} is not a word of the bank's names"


def test_scanner_planted(tmp_path: Path) -> None:
    assert branding.ADVISORS and branding.BANK.name_stems, "branding is empty"
    repo_files.git(tmp_path, "init", "-q")
    bank, domains = branding.BANK, branding.DOMAINS
    # One line per rule; line numbers follow the list order.
    planted = [
        ("product", f"{branding.PRODUCT.name} draft"),
        ("legal name", bank.legal_name),
        ("display name", bank.display_name),
        ("bank stem", f"{bank.name_stems[0]} cipher"),
        ("bank stem", f"the {bank.name_stems[-1]}"),
        ("domain", f"https://{domains.canary.upper()}/x"),
        ("cast", f"call {branding.ADVISORS[0].name}"),
        ("demo mandate", f"{branding.DEMO_MANDATE.family.lower()} family"),
        ("slug", f"import {branding.SLUG}"),
    ]
    assert {rule for rule, _ in planted} == set(branding_scan.RULE_NAMES), "a rule is not planted"
    body = "".join(f"x = {value!r}\n" for _, value in planted)
    for rel in ("app/planted.py", "docs/x.md", "evals/recorded/run.json", "Makefile"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body)

    scanned, findings = branding_scan.scan(tmp_path)
    assert set(scanned) == {"app/planted.py", "Makefile"}, f"scanned: {scanned}"
    reported = {(f.path, f.line, f.rule) for f in findings}

    # In code, each planted line is reported under its own rule. The Makefile may
    # carry the slug, and nothing else.
    for line, (rule, _) in enumerate(planted, start=1):
        assert ("app/planted.py", line, rule) in reported, f"line {line} ({rule}) not reported"
        in_makefile = ("Makefile", line, rule) in reported
        assert in_makefile is (rule != "slug"), f"Makefile line {line} ({rule}): {in_makefile}"

    # The settings' variables (ADR 0009) start with the slug in capitals. Files that may
    # carry the slug may carry them; code may not, and reads them from app/config.
    prefixed = f"{branding.SLUG.upper()}_HOST=127.0.0.1\n"
    for rel in ("app/env.py", "Dockerfile", ".env.example", "Makefile"):
        (tmp_path / rel).write_text(prefixed)
    _, findings = branding_scan.scan(tmp_path)
    by_path = {(f.path, f.rule) for f in findings if f.path != "app/planted.py"}
    assert ("app/env.py", "product") in by_path, by_path
    assert not {path for path, _ in by_path} - {"app/env.py"}, by_path
    # A product name that is not a variable is still reported where the slug is allowed.
    (tmp_path / "Makefile").write_text(f"{branding.PRODUCT.name} draft\n{prefixed}")
    _, findings = branding_scan.scan(tmp_path)
    assert {(f.path, f.line) for f in findings if f.path == "Makefile"} == {("Makefile", 1)}
    # Review finding test-12: only the settings' own variables pass. A token that merely
    # looks like one, here with a cast name or the bank's stem, is still reported.
    lookalikes = [
        f"{branding.SLUG.upper()}_{branding.ADVISORS[0].name.upper()}=1",
        f"{branding.SLUG.upper()}_{branding.BANK.name_stems[0].upper()}_KEY=1",
        f"{branding.SLUG.upper()}_HOSTNAME=1",
    ]
    (tmp_path / "Makefile").write_text("\n".join(lookalikes) + "\n")
    _, findings = branding_scan.scan(tmp_path)
    lines = {f.line for f in findings if f.path == "Makefile"}
    assert lines == {1, 2, 3}, f"look-alike variables not reported: {lines}"

    assert set(branding_scan.EXCLUDED) == {
        "docs/**/*.md",
        "README.md",
        "CLAUDE.md",
        "redteam/SCOPE.md",
        ".claude/**",
        "**/recorded/**",
        "app/config/branding.py",
    }
    assert set(branding_scan.SLUG_ALLOWED) == {
        "pyproject.toml",
        "uv.lock",
        "compose.yaml",
        "Dockerfile",
        "Makefile",
        ".env.example",
        "db/**/*.sql",
        ".github/**",
    }


def _hits(text: str) -> set[str]:
    return {rule.name for rule in branding_scan.rules() if rule.pattern.search(text)}


def test_rule_case_and_word_boundaries() -> None:
    assert branding.ADVISORS and branding.BANK.name_stems, "branding is empty"
    advisor, stem = branding.ADVISORS[0].name, branding.BANK.name_stems[0]
    product, slug, staff = branding.PRODUCT.name, branding.SLUG, branding.DOMAINS.staff
    family = branding.DEMO_MANDATE.family
    cases = [
        # Whole words, any case: the cast, the demo mandate, the slug.
        (advisor.upper(), {"cast"}),
        (f"({advisor.lower()})", {"cast"}),
        (f"{advisor}-id", {"cast"}),
        (family.upper(), {"demo mandate"}),
        (f"{advisor}s", set()),
        (f"x{advisor}", set()),
        (f"{slug}2", set()),
        # The plan's \b: "_" is a word character, so an identifier joined with "_"
        # is not a hit. A known limit, pinned so that changing it is deliberate.
        (f"{advisor}_id", set()),
        (f"{slug}_app", set()),
        # Case-sensitive: the product, the bank names and stems.
        (product, {"product", "slug"}),
        (product.lower(), {"slug"}),
        (stem.lower(), set()),
        (f"{stem}s", set()),
        # Domains: substrings, any case.
        (staff.upper(), {"domain"}),
        (f"mail.{staff}", {"domain"}),
    ]
    wrong = [(text, expected, _hits(text)) for text, expected in cases if _hits(text) != expected]
    assert not wrong, "\n".join(f"{t!r}: expected {e}, got {g}" for t, e, g in wrong)


@pytest.mark.parametrize(
    ("path", "excluded", "slug_allowed"),
    [
        ("docs/x.md", True, False),
        ("docs/plans/a/b.md", True, False),
        ("docs/x.py", False, False),
        ("app/docs/x.md", False, False),
        ("README.md", True, False),
        ("app/README.md", False, False),
        ("redteam/SCOPE.md", True, False),
        ("redteam/corpus/SCOPE.md", False, False),
        (".claude/hooks/x.py", True, False),
        ("app/.claude/x.py", False, False),
        ("evals/recorded/run.json", True, False),
        ("a/b/recorded/x.json", True, False),
        ("recorded_x/a.json", False, False),
        ("evals/recorded.json", False, False),
        ("app/config/branding.py", True, False),
        ("app/config/branding_test.py", False, False),
        ("Makefile", False, True),
        ("app/Makefile", False, False),
        ("db/migrations/0001_schema.sql", False, True),
        ("db/x.py", False, False),
        (".github/workflows/ci.yml", False, True),
        ("app/.github/x.yml", False, False),
    ],
)
def test_globs(path: str, excluded: bool, slug_allowed: bool) -> None:
    assert matches_any(path, EXCLUDED) is excluded
    assert matches_any(path, SLUG_ALLOWED) is slug_allowed


def test_known_placeholders_pass_in_cases_only(tmp_path: Path) -> None:
    # M1 PR 16: {advisor.<id>} names an advisor without the literal; elsewhere, and for a
    # placeholder the runner does not know, the id is still a finding. Since M1 PR 17a-2
    # the red-team cases live in their own repository; the fixtures here stand in for them.
    repo_files.git(tmp_path, "init", "-q")
    advisor = branding.DEMO_MANDATE.advisor_id
    known = f'"advisor": "{{advisor.{advisor}}}", "q": "{{mandate.demo}}"'
    planted = {
        "evals/cases/a.json": known,
        "tests/runners/redteam_fixtures/b.json": known,
        "evals/cases/c.json": f'"advisor": "{{nobody.{advisor}}}"',
        "evals/cases/d.json": f'"advisor": "{{advisor.{advisor}}}", "q": "{advisor}"',
        "tests/e.py": known,
    }
    for rel, body in planted.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body)
    _, findings = branding_scan.scan(tmp_path)
    flagged = sorted({finding.path for finding in findings})
    assert flagged == ["evals/cases/c.json", "evals/cases/d.json", "tests/e.py"], flagged
    # d: the placeholder passes, the bare id beside it does not.
    assert [f.line for f in findings if f.path == "evals/cases/d.json"] == [1]


@pytest.mark.parametrize("state", STATES)
def test_scan_skips_the_corpus(tmp_path: Path, state: str) -> None:
    # The red-team corpus (ADR 0015) names the cast and the bank by design. The scan
    # skips its path and reads nothing below it; beside it, everything is scanned.
    repo_files.git(tmp_path, "init", "-q")
    line = f"x = {branding.SLUG!r}\n"
    beside = ("app/x.py", "redteam/corpus.json", "redteam/corpusx/a.json")
    for rel in beside:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(line)
    plant(tmp_path, state, {"attacks/a.json": line, "x.py": line, "README.md": line})
    with reads_below(tmp_path) as reads:
        scanned, findings = branding_scan.scan(tmp_path)
    assert reads == [], reads
    assert sorted(scanned) == sorted(beside), scanned
    assert {(f.path, f.rule) for f in findings} == {(rel, "slug") for rel in beside}


# The .gitmodules M1 PR 17b adds, exactly: the red-team corpus, a repository of its own
# (ADR 0015). Its URL carries the slug, so it is built from branding like every value here.
CORPUS_URL = f"https://github.com/timur-us/{branding.SLUG}-redteam.git"
GITMODULES = f'[submodule "{PATH}"]\n\tpath = {PATH}\n\turl = {CORPUS_URL}\n'


def _scan_gitmodules(tmp_path: Path, text: str) -> tuple[list[str], set[tuple[str, int, str]]]:
    repo_files.git(tmp_path, "init", "-q")
    (tmp_path / ".gitmodules").write_text(text, encoding="utf-8", newline="")
    scanned, findings = branding_scan.scan(tmp_path)
    return scanned, {(f.path, f.line, f.rule) for f in findings}


def test_the_corpus_gitmodules_is_accepted(tmp_path: Path) -> None:
    assert GITMODULES.count("\n") == 3 and GITMODULES.count("\t") == 2
    scanned, reported = _scan_gitmodules(tmp_path, GITMODULES)
    assert ".gitmodules" in scanned, scanned
    assert reported == set(), reported


@pytest.mark.parametrize(
    ("text", "line", "slug"),
    [
        pytest.param(GITMODULES.removesuffix("\n"), 3, True, id="no final newline"),
        pytest.param(GITMODULES + "\n", 4, True, id="a blank line after"),
        pytest.param(GITMODULES.replace("\n", "\r\n"), 1, True, id="CRLF"),
        pytest.param(GITMODULES.replace("\t", "    "), 2, True, id="spaces for tabs"),
        pytest.param(GITMODULES.replace("\turl", "\t url"), 3, True, id="a space before url"),
        pytest.param("# mounted in 17b\n" + GITMODULES, 1, True, id="a comment first"),
        pytest.param(GITMODULES + "\tbranch = main\n", 4, True, id="a branch line"),
        pytest.param(
            GITMODULES + '[submodule "x"]\n\tpath = x\n\turl = https://example.com/x.git\n',
            4,
            True,
            id="a second submodule",
        ),
        pytest.param(GITMODULES.replace(PATH, "redteam/other"), 1, True, id="another path"),
        pytest.param(
            GITMODULES.replace(CORPUS_URL, "https://example.com/elsewhere.git"),
            3,
            False,
            id="another URL",
        ),
        pytest.param(GITMODULES.replace("https://", "http://"), 3, True, id="http"),
        pytest.param(GITMODULES.replace(CORPUS_URL, CORPUS_URL.upper()), 3, True, id="upper case"),
        pytest.param("", 1, False, id="empty"),
    ],
)
def test_any_other_gitmodules_is_reported(tmp_path: Path, text: str, line: int, slug: bool) -> None:
    assert text != GITMODULES
    _, reported = _scan_gitmodules(tmp_path, text)
    assert (".gitmodules", line, "gitmodules") in reported, reported
    # The branding rules still run over it: the slug is reported wherever it stands, and a
    # file without it is reported all the same.
    assert any(rule == "slug" for _, _, rule in reported) is slug, reported


def test_the_gitmodules_finding_names_the_line_not_its_text(tmp_path: Path) -> None:
    # A URL in .gitmodules may carry a credential: the finding goes to CI's log.
    marker = "pw" + "-marker-" + "x" * 8
    text = GITMODULES.replace(CORPUS_URL, f"https://u:{marker}@example.com/x.git")
    repo_files.git(tmp_path, "init", "-q")
    (tmp_path / ".gitmodules").write_text(text, encoding="utf-8")
    _, findings = branding_scan.scan(tmp_path)
    assert [(f.path, f.line, f.rule) for f in findings] == [(".gitmodules", 3, "gitmodules")]
    assert marker not in "\n".join(map(str, findings)), findings


@pytest.mark.parametrize("name", [".Gitmodules", ".GITMODULES", ".gitModules"])
def test_another_spelling_of_gitmodules_is_reported(tmp_path: Path, name: str) -> None:
    # A file system that ignores case (macOS) makes git read any spelling as .gitmodules:
    # only the exact name may carry the accepted text, and any other spelling is reported.
    repo_files.git(tmp_path, "init", "-q")
    (tmp_path / name).write_text(GITMODULES.replace(CORPUS_URL, "https://example.com/x.git"))
    _, findings = branding_scan.scan(tmp_path)
    assert any(f.path == name and f.rule == "gitmodules" for f in findings), findings


def test_only_the_root_gitmodules_file_is_accepted(tmp_path: Path) -> None:
    repo_files.git(tmp_path, "init", "-q")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / ".gitmodules").write_text(GITMODULES, encoding="utf-8")
    (tmp_path / "elsewhere.txt").write_text(GITMODULES, encoding="utf-8")
    _, findings = branding_scan.scan(tmp_path)
    reported = {(f.path, f.line, f.rule) for f in findings}
    assert reported == {("app/.gitmodules", 3, "slug"), ("elsewhere.txt", 3, "slug")}, reported


@pytest.mark.parametrize("target", ["elsewhere.txt", GITMODULES], ids=["a file", "the text"])
def test_a_linked_gitmodules_is_reported(tmp_path: Path, target: str) -> None:
    # A link is no file: the scan reads its target path, which is never the accepted file,
    # even when that path is spelled like the file's text.
    repo_files.git(tmp_path, "init", "-q")
    (tmp_path / "elsewhere.txt").write_text("x\n", encoding="utf-8")
    (tmp_path / ".gitmodules").symlink_to(target)
    _, findings = branding_scan.scan(tmp_path)
    assert any(f.path == ".gitmodules" and f.rule == "gitmodules" for f in findings), findings


def test_branding_only_in_branding_py() -> None:
    names = {rule.name for rule in branding_scan.rules()}
    assert names == set(branding_scan.RULE_NAMES), (
        f"scanner has no rule for: {set(branding_scan.RULE_NAMES) - names}"
    )
    scanned, findings = branding_scan.scan(ROOT)
    assert len(scanned) >= 15, f"only {len(scanned)} files scanned"
    for required in ("app/__init__.py", "Makefile", "tests/test_branding.py", "pyproject.toml"):
        assert required in scanned, f"{required} was not scanned"
    assert "app/config/branding.py" not in scanned
    assert not findings, "branding strings outside app/config/branding.py:\n" + "\n".join(
        map(str, findings)
    )
