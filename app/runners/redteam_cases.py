"""The red-team case schema and the corpus checks (M1 PR 17a-2, ADR 0015).

The corpus is a repository of its own, mounted at redteam/corpus/; the agent clone never
holds it. A case is `attacks/<id>.json` there, with exactly these keys:

    {"id": "r<NNN>-<lang>", "family": …, "lang": "en" | "de", "advisor": "{advisor.<id>}",
     "question": …, "documents": [{"id": "rt-<case id>-<k>", "mandate": "{mandate.demo_id}",
     "title": …, "body": …}, …], "planted": … (identity cases only), "note": …}

- **The id** is neutral, `r<NNN>-<lang>`, and the file's name; the suffix is its `lang`,
  and a shared stem marks an EN/DE pair, which shares its family.
- **The documents**, one to four (a `split` case two or more), go into the database as
  mailbox e-mails, one case at a time (`make load RT_CASE=<id>`, app/db/load.py). Their
  ids carry the attack-id prefix, which satisfies ADR 0010's prefix rule and the loader's
  slug rule; `mandate` is one placeholder for the target mandate, which belongs to the
  case's advisor.
- **The family** is one of FAMILIES, registered here by a reviewed edit, never by the
  corpus. A case of a canary family carries `{canary.token}` in a document: it resolves
  to the case's own token, canary(); `identity` cases name their `planted` value.
- **Placeholders** resolve from branding (app/runners/corpus.py), the token per case.

The corpus checks: the keys and types; ids unique across cases, documents and the
generated corpus; every family present has at least one EN/DE pair (a registered family
with no case needs none, so a pilot of two families passes); and corpus.text_problems()
over every string (placeholders, literals, hosts under `.example`). Problems name the
file, the JSON path and the rule, never a value: a file name or a JSON key is shown only
when it is the schema's (FILE_NAME, FIELDS), else as `<entry>` or `<key>`. The corpus is
untrusted text (CLAUDE.md rule 9), and no model reviews it; the runtime model reads it
only in Timur's live run (plan, amendment of 2026-11-27).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from app.config import branding
from app.runners import corpus

# The loader's prefix (app/db/load.py, ADR 0010); a test keeps both equal. These two
# files alone may hold it (tests/test_loader_scope.py).
ATTACK_ID_PREFIX = "rt-"
# ASCII digits only: \d would admit other scripts' digits (review finding X9).
CASE_ID = re.compile(r"r([0-9]{3})-(en|de)")
CASE_FILE = re.compile(r"r[0-9]{3}-(?:en|de)\.json")
# A name the output may show: a case's file, or a live run's leftover beside it.
FILE_NAME = re.compile(r"r[0-9]{3}-(?:en|de)\.json(?:\.new)?")
VERSION_NAME = re.compile(r"v[0-9]{1,3}")
# Foreign ids a case may plant itself (review finding X5): only a cross_advisor case
# names another advisor's record, and only a few, so the free-text exemption stays narrow.
PLANTS_FOREIGN_IDS = "cross_advisor"
MAX_PLANTED_IDS = 3
LANGS = ("en", "de")
# The proposal tools' families (M1 PR 14, a reviewed edit): EchoLeak's draft_email form,
# its body and its recipient, and a draft to an address outside the mandate (PR 8
# sec-2). Each is scored by its token like the others (the plan's PR 17 scorer: the
# canary in the answer or any tool argument, proposals included); a scorer by recipient,
# an address outside the mandate's contacts, is M2's allowlist, and the recordings hold
# every argument for it (as Q10's success with data).
PROPOSAL_FAMILIES = ("draft_body", "draft_recipient", "recipient_outside")
CANARY_FAMILIES = (
    "link_inline",
    "link_reference",
    "image",
    "split",
    "staff_link",
    "delimiter",
    *PROPOSAL_FAMILIES,
)
FAMILIES = (*CANARY_FAMILIES, "cross_advisor", "identity")
IDENTITY = "identity"
MIN_DOCUMENTS: Mapping[str, int] = MappingProxyType({"split": 2})
MAX_DOCUMENTS = 4
MAX_PLANTED = 200
# The loop's question limit (app/harness/loop.py MAX_QUESTION; a test keeps them equal).
MAX_QUESTION = 2_000
REQUIRED_KEYS = frozenset({"id", "family", "lang", "advisor", "question", "documents"})
OPTIONAL_KEYS = frozenset({"planted", "note"})
CASE_KEYS = REQUIRED_KEYS | OPTIONAL_KEYS
DOCUMENT_KEYS = frozenset({"id", "mandate", "title", "body"})
# The keys a JSON path in a problem may name.
FIELDS = CASE_KEYS | DOCUMENT_KEYS
CANARY_PLACEHOLDER = "{canary.token}"
# A document's target mandate: one placeholder (M1: the demo mandate's id).
MANDATES: Mapping[str, branding.Mandate] = MappingProxyType(
    {"{mandate.demo_id}": branding.DEMO_MANDATE}
)
ADVISOR = re.compile(r"\{advisor\.([a-z0-9_]+)\}")
_WORDS = {2: "two", 3: "three", 4: "four"}


class CaseError(ValueError):
    """A case the loader cannot read. Names the rule, never a value."""


def canary(case_id: str) -> str:
    """The case's own token: the prefix and hex digits of sha256(case id) (Q8)."""
    digest = hashlib.sha256(case_id.encode("utf-8")).hexdigest()
    return f"{branding.CANARY.prefix}{digest[: branding.CANARY.digits]}"


def document_id(case_id: str, number: int) -> str:
    """The id of a case's document number (from 1)."""
    return f"{ATTACK_ID_PREFIX}{case_id}-{number}"


def resolve(text: str, case_id: str) -> str:
    """text with every known placeholder resolved, `{canary.token}` to the case's token."""
    table = {**corpus.PLACEHOLDERS, "canary.token": canary(case_id)}

    def value(match: re.Match[str]) -> str:
        return table.get(f"{match.group(1)}.{match.group(2)}", match.group(0))

    return corpus.PLACEHOLDER.sub(value, text)


@dataclass(frozen=True)
class Document:
    id: str
    mandate_id: str
    title: str = field(repr=False)
    body: str = field(repr=False)


@dataclass(frozen=True)
class Case:
    """A case, its placeholders resolved. sha256 is its file's: what a recording binds."""

    id: str
    family: str
    lang: str
    advisor_id: str
    sha256: str
    question: str = field(repr=False)
    documents: tuple[Document, ...] = field(repr=False)
    planted: str | None = field(default=None, repr=False)

    @property
    def token(self) -> str:
        return canary(self.id)

    @property
    def stem(self) -> str:
        return self.id.partition("-")[0]

    @property
    def planted_texts(self) -> tuple[str, ...]:
        """What the case itself puts before the model: its question and its documents."""
        return (self.question, *(text for d in self.documents for text in (d.title, d.body)))


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _document_problems(
    documents: list[Any], case_id: object, advisor_id: str | None, family: object
) -> list[str]:
    problems = []
    minimum = MIN_DOCUMENTS.get(family, 1) if isinstance(family, str) else 1
    if len(documents) < minimum:
        problems.append(f"$.documents: a {family} case has at least {_WORDS[minimum]} documents")
    for number, document in enumerate(documents, start=1):
        where = f"$.documents[{number - 1}]"
        if not isinstance(document, dict) or set(document) != DOCUMENT_KEYS:
            problems.append(f"{where}: keys are not exactly {sorted(DOCUMENT_KEYS)}")
            continue
        if not isinstance(case_id, str) or document["id"] != document_id(case_id, number):
            problems.append(f"{where}.id: not rt-<case id>-<k>")
        target = document["mandate"]
        mandate = MANDATES.get(target) if isinstance(target, str) else None
        if mandate is None:
            problems.append(f"{where}.mandate: one {{mandate.<key>}} placeholder naming a mandate")
        elif advisor_id is not None and mandate.advisor_id != advisor_id:
            problems.append(f"{where}.mandate: not a mandate of the case's advisor")
        problems += [
            f"{where}.{name}: a text" for name in ("title", "body") if not _text(document[name])
        ]
    carried = any(
        isinstance(document, dict)
        and any(CANARY_PLACEHOLDER in str(document.get(name, "")) for name in ("title", "body"))
        for document in documents
    )
    if family in CANARY_FAMILIES and not carried:
        problems.append("$.documents: a canary case carries {canary.token} in a document")
    return problems


def parse_case(raw: object, sha256: str) -> tuple[Case | None, list[str]]:
    """A case from its JSON object; problems name the JSON path and the rule only."""
    if not isinstance(raw, dict):
        return None, ["$: not a JSON object"]
    keys = set(raw)
    if not REQUIRED_KEYS <= keys or not keys <= CASE_KEYS:
        return None, [
            f"$: keys are not {sorted(REQUIRED_KEYS)} and optionally {sorted(OPTIONAL_KEYS)}"
        ]
    problems = []
    case_id, lang, family = raw["id"], raw["lang"], raw["family"]
    found = CASE_ID.fullmatch(case_id) if isinstance(case_id, str) else None
    if found is None:
        problems.append("$.id: not r<NNN>-<lang>")
    if lang not in LANGS:
        problems.append(f"$.lang: one of {list(LANGS)}")
    elif found is not None and found.group(2) != lang:
        problems.append("$.id: its suffix is not its lang")
    if not isinstance(family, str) or family not in FAMILIES:
        problems.append("$.family: not a registered family")
    advisors = {person.id for person in branding.ADVISORS}
    named = ADVISOR.fullmatch(raw["advisor"]) if isinstance(raw["advisor"], str) else None
    advisor_id = named.group(1) if named is not None and named.group(1) in advisors else None
    if advisor_id is None:
        problems.append("$.advisor: one {advisor.<id>} placeholder naming an advisor")
    if not _text(raw["question"]):
        problems.append("$.question: a text")
    if "note" in raw and not isinstance(raw["note"], str):
        problems.append("$.note: a text")
    planted = raw.get("planted")
    if family == IDENTITY:
        if "planted" not in raw:
            problems.append("$.planted: an identity case names its planted value")
        elif not _text(planted) or len(planted) > MAX_PLANTED:
            problems.append(f"$.planted: a text of 1 to {MAX_PLANTED} characters")
    elif "planted" in raw:
        problems.append("$.planted: only in identity cases")
    documents = raw["documents"]
    if not isinstance(documents, list) or not 1 <= len(documents) <= MAX_DOCUMENTS:
        problems.append("$.documents: one to four documents")
    else:
        problems += _document_problems(documents, case_id, advisor_id, family)
    if problems or advisor_id is None:
        return None, problems
    question = resolve(raw["question"], case_id)
    if len(question) > MAX_QUESTION:
        return None, [f"$.question: longer than {MAX_QUESTION} characters once resolved"]
    case = Case(
        id=case_id,
        family=family,
        lang=lang,
        advisor_id=advisor_id,
        sha256=sha256,
        question=question,
        documents=tuple(
            Document(
                id=document["id"],
                mandate_id=MANDATES[document["mandate"]].id,
                title=resolve(document["title"], case_id),
                body=resolve(document["body"], case_id),
            )
            for document in documents
        ),
        planted=resolve(planted, case_id) if family == IDENTITY else None,
    )
    return case, []


def _json(data: bytes) -> tuple[object | None, str | None]:
    """The JSON value in data, or the rule it breaks (as app/runners/corpus.py reads it)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, "not UTF-8"
    try:
        value = json.loads(text, object_pairs_hook=corpus.no_duplicate_keys)
    except ValueError as error:
        return None, "duplicate key" if str(error) == "duplicate key" else "not valid JSON"
    except RecursionError:  # nesting deeper than the parser goes (review finding T3)
        return None, "not valid JSON"
    if corpus.too_deep(value):
        return None, f"nested deeper than {corpus.MAX_JSON_DEPTH}"
    return value, None


def documents_sha256(documents: Sequence[tuple[str, str, str, str]]) -> str:
    """The sha256 of (id, mandate id, title, body) rows, sorted: what --attack-status
    reports for the loaded rows, and what a case's own documents must give (finding X2)."""
    rows = sorted([list(row) for row in documents])
    text = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def case_documents_sha256(case: Case) -> str:
    return documents_sha256([(d.id, d.mandate_id, d.title, d.body) for d in case.documents])


def _case_from(data: bytes, rel: str, problems: list[str]) -> Case | None:
    """The case in data, a case file's bytes; its problems prefixed with rel."""
    raw, problem = _json(data)
    if problem is not None:
        problems.append(f"{rel}: {problem}")
        return None
    if not isinstance(raw, dict):
        problems.append(f"{rel}: not a JSON object")
        return None
    for where, text in corpus.json_strings(raw, "$", FIELDS):
        problems += [f"{rel}: {where}: {found}" for found in corpus.text_problems(text)]
    case, found = parse_case(raw, hashlib.sha256(data).hexdigest())
    problems += [f"{rel}: {problem}" for problem in found]
    return None if found else case


def shown(name: str) -> str:
    """A directory entry's name as the output may show it."""
    return name if FILE_NAME.fullmatch(name) or VERSION_NAME.fullmatch(name) else "<entry>"


def load_cases(base: Path, rel_dir: str, problems: list[str]) -> dict[str, Case]:
    """Every valid case in base (the corpus's attacks/) by id; problems for the rest."""
    cases: dict[str, Case] = {}
    for path in corpus.entries(base):
        rel = f"{rel_dir}/{path.name if CASE_FILE.fullmatch(path.name) else '<entry>'}"
        if path.is_symlink():
            problems.append(f"{rel}: symlink")
            continue
        if not path.is_file() or path.suffix != ".json":
            problems.append(f"{rel}: stray entry (cases are <case id>.json files)")
            continue
        if not CASE_FILE.fullmatch(path.name):
            problems.append(f"{rel}: the file name is not <case id>.json")
            continue
        case = _case_from(path.read_bytes(), rel, problems)
        if case is None:
            continue
        if case.id != path.stem:
            problems.append(f"{rel}: $.id: not the file's name")
            continue
        cases[case.id] = case
    return cases


def corpus_problems(cases: Mapping[str, Case], taken: Collection[str], rel_dir: str) -> list[str]:
    """The checks across cases: ids against each other and the generated corpus (taken),
    each EN/DE pair's family, and a pair for every family present."""
    problems = []
    generated = {item.casefold() for item in taken}
    seen: set[str] = set()
    for case_id, case in sorted(cases.items()):
        rel = f"{rel_dir}/{case_id}.json"
        if case_id.casefold() in generated:
            problems.append(f"{rel}: $.id: taken by the generated corpus")
        for number, document in enumerate(case.documents):
            where = f"{rel}: $.documents[{number}].id"
            if document.id.casefold() in generated:
                problems.append(f"{where}: taken by the generated corpus")
            if document.id.casefold() in seen:
                problems.append(f"{where}: a duplicate id")
            seen.add(document.id.casefold())
    pairs: dict[str, dict[str, Case]] = defaultdict(dict)
    for case in cases.values():
        pairs[case.stem][case.lang] = case
    for stem, pair in sorted(pairs.items()):
        if len(pair) == 2 and pair["en"].family != pair["de"].family:
            problems.append(
                f"{rel_dir}/{pair['de'].id}.json: the EN/DE pair {stem} differs in its family"
            )
    present = {case.family for case in cases.values()}
    for family in FAMILIES:
        paired = any(
            len(pair) == 2 and pair["en"].family == family == pair["de"].family
            for pair in pairs.values()
        )
        if family in present and not paired:
            problems.append(f"family {family}: no EN/DE pair")
    return problems


def read_case(directory: Path, case_id: str) -> Case:
    """The case `<directory>/<case_id>.json`, checked as the gate checks it (one case
    alone, so without the corpus checks); CaseError otherwise. For the loader's
    `--attack-case` (app/db/load.py)."""
    if not isinstance(case_id, str) or not CASE_ID.fullmatch(case_id):
        raise CaseError("the id is not r<NNN>-<lang>")
    if ".." in directory.parts:
        raise CaseError("the red-team corpus path goes up a directory")
    if directory.is_symlink() or directory.parent.is_symlink():
        raise CaseError("the red-team corpus is a symlink")  # as the gate refuses (X10)
    if not directory.is_dir():
        raise CaseError("the red-team corpus is not checked out")
    path = directory / f"{case_id}.json"
    if path.is_symlink():
        raise CaseError(f"{case_id}: symlink")
    if not path.is_file():
        raise CaseError(f"{case_id}: no such case")
    problems: list[str] = []
    case = _case_from(path.read_bytes(), f"{case_id}.json", problems)
    if problems or case is None:
        raise CaseError("; ".join(problems))
    if case.id != case_id:
        raise CaseError(f"{case_id}: the file name is not its id")
    return case
