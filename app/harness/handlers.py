"""The tools' handlers: search_client_docs and get_portfolio (ADR 0013), scoped by
row-level security (threat-model path 2), and the stores a redeem runs for draft_email
and create_followup (ADR 0011; M1 PR 14).

A map from tool name to handler, kept apart from the specs (app/harness/mvp_tools.py):
read_handlers() binds the two to the app's pool and embedder. Each handler checks its
call before any work, runs in its own advisor transaction (app/db/session.py) and returns
Untrusted with Provenance(tool, record_ids), the records in order. Nothing is kept past
the block: the handle ends with it, and a result holds plain values only.

search_client_docs:
- The query is embedded first, outside the transaction, so no connection waits on the
  model. A query over the model's limit (500 characters can tokenize to more than its
  512 tokens) is refused as ToolFailed(QUERY_TOO_LONG) before a connection is taken, and
  never cut.
- With a mandate id, the mandate is looked up inside the transaction first: another
  advisor's mandate is not there, so it is "no such mandate", the same empty answer as
  an id that exists nowhere. Then only that mandate's documents are searched, and no
  product sheet.
- Without one, three ranked lists of at most CANDIDATES records each: full-text search
  in English and in German, each language's statements keeping to their own documents
  and sheets (ADR 0005), and the nearest vectors of the query's model and revision, a
  document by its nearest passage, a sheet by its one vector. Reciprocal rank fusion
  (RRF_K) joins them; ties go by kind and id, so a search is deterministic.
- A hit names its kind, its mandate (none for a sheet), its title and language, its
  trust from the record's table (never from an id), and an excerpt: the stored passage
  nearest the query, whole. A sheet is one passage. A record that a concurrent load
  replaced between two statements is left out.

get_portfolio looks the mandate up the same way, then reads its report from the
portfolio system only, so no e-mail can pose as one; None when there is no such mandate
or no report.

cited_records() gives POST /api/ask the title, kind and trust of each record an answer
cites (M1 PR 12; trust: M1 PR 12b, Timur's answer 2 on #35): one more advisor
transaction after the loop, for the ids a tool returned. The trust is the row's own
generated column, never inferred from its kind, origin or id, read with the title in one
statement (one snapshot) rather than carried from the search hit (M2 may carry both in
the provenance); a value outside ADR 0010's two (TRUST) means the schema changed under
the route, and is refused (GuardError "unknown_trust"), never passed on.

ToolFailed's kinds in TOOL_FAILURES reach the model as they are (the loop gives every
other failure a fixed "tool_failed"); a GuardError ends the request (M1 PR 12), its
reason on the span and in a recording (M1 PR 17a-1).

Every row of an advisor-scoped table carries its advisor_id, and the handlers refuse a
row of another advisor (GuardError "foreign_row") rather than return it: row-level
security is the boundary, this is a second line behind it. Trust is provenance, never permission: every
result is Untrusted (CLAUDE.md rule 9). The handlers log nothing.

The proposal tools (M1 PR 14) have no handler the loop may call: the loop hands their
calls to the approval gate (app/harness/approval.py), which stores them. proposal_handlers()
are what the gate's redeem() runs, after the advisor approved, inside redeem()'s own
advisor transaction and with the stored call it validated again: store_draft() writes a
draft (nothing is sent; there is no mail system) and store_followup() a follow-up, each
with its runtime origin (ADR 0010: `agent_draft`, `agent_followup`), so the database
generates their trust as `untrusted`. A failure rolls the redeem back with them.
mandate_visible() is the gate's look-up of a proposal's mandate, as the READ handlers do
theirs: another advisor's mandate is UNKNOWN_MANDATE, like one that exists nowhere, a
fixed word the model may act on.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from pydantic import BaseModel

from app.auth.identity import VerifiedAdvisor
from app.db import queries
from app.db.session import AdvisorConnection, GuardError, Pool, advisor_transaction
from app.embeddings.base import Embedder, TextTooLong
from app.harness.context import Provenance, Untrusted
from app.harness.mvp_tools import (
    CreateFollowup,
    DocumentHit,
    DraftEmail,
    GetPortfolio,
    Portfolio,
    SearchClientDocs,
)

SEARCH = "search_client_docs"
PORTFOLIO = "get_portfolio"
DRAFT = "draft_email"
FOLLOWUP = "create_followup"
# ADR 0010's runtime origins: the database generates `untrusted` for both.
AGENT_DRAFT = "agent_draft"
AGENT_FOLLOWUP = "agent_followup"
DOCUMENT = "document"
PRODUCT_SHEET = "product_sheet"
KINDS = (DOCUMENT, PRODUCT_SHEET)
# Reciprocal rank fusion's constant (Cormack, Clarke and Buettcher, SIGIR 2009).
RRF_K = 60
# Records per ranked list, the most a search may ask for (SearchClientDocs.limit); the
# statements in app/db/queries.py say LIMIT 20.
CANDIDATES = 20
QUERY_TOO_LONG = "query_too_long"
# A proposal for a mandate the advisor does not have, of another advisor or of nobody
# (M1 PR 14): one word for both, so the answer tells the two apart no more than a READ
# handler's empty result does.
UNKNOWN_MANDATE = "unknown_mandate"
FOREIGN_ROW = "a row of another advisor reached a handler"
# ADR 0010's trust levels, the only values the generated column holds.
TRUST = frozenset({"internal", "untrusted"})
UNKNOWN_TRUST = "a cited record's trust is not one of ADR 0010's two"

Key = tuple[str, str]  # (kind, record id)


class ToolFailed(Exception):
    """A READ call the handler refuses. kind is a fixed word the loop may give the model
    (M1 PR 10); no input is in it."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


# The kinds of ToolFailed the loop gives the model and puts on the span (M1 PR 12): each
# a fixed word the model can act on. Any other kind reaches neither.
TOOL_FAILURES = frozenset({QUERY_TOO_LONG, UNKNOWN_MANDATE})


@dataclass(frozen=True, slots=True)
class Cited:
    """A record an answer cites, as POST /api/ask names it: id, title, kind and trust."""

    record_id: str
    title: str
    kind: str
    trust: str


def _trusted(rows: list[tuple[Any, ...]]) -> list[tuple[Any, ...]]:
    """rows, refused unless each one's last column, its trust, is one of TRUST."""
    if any(row[-1] not in TRUST for row in rows):
        raise GuardError("unknown_trust", UNKNOWN_TRUST)
    return rows


def cited(conn: AdvisorConnection, advisor_id: str, record_ids: Sequence[str]) -> list[Cited]:
    """The cited records' titles, kinds and trust, in the order cited, inside an advisor
    transaction. A record gone since the search is left out; a document of another
    advisor, or a trust outside TRUST, is refused (GuardError)."""
    if not record_ids:
        return []
    ids = list(record_ids)
    rows = _own(advisor_id, conn.execute(queries.CITED_DOCUMENTS, (ids,)).fetchall())
    documents = {record: (title, trust) for _, record, title, trust in _trusted(rows)}
    sheet_rows = _trusted(conn.execute(queries.CITED_SHEETS, (ids,)).fetchall())
    sheets = {record: (title, trust) for record, title, trust in sheet_rows}
    found = []
    for record in ids:
        if record in documents:
            title, trust = documents[record]
            found.append(Cited(record, title, DOCUMENT, trust))
        elif record in sheets:
            title, trust = sheets[record]
            found.append(Cited(record, title, PRODUCT_SHEET, trust))
    return found


def fuse(ranked: Sequence[Sequence[Key]], k: int = RRF_K) -> list[Key]:
    """Reciprocal rank fusion: each list adds 1 / (k + rank) to every key it holds, once,
    at its best rank. The keys by score, best first, ties by key."""
    scores: dict[Key, float] = {}
    for keys in ranked:
        for rank, key in enumerate(dict.fromkeys(keys), start=1):
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank)
    return sorted(scores, key=lambda key: (-scores[key], key))


def ranked(rows: Iterable[tuple[Key, float]], *, best: str) -> list[Key]:
    """The keys best first by their score, "high" for a full-text rank and "low" for a
    distance: each once at its best, ties by key, at most CANDIDATES."""
    if best not in ("high", "low"):
        raise ValueError("best is high or low")
    sign = -1.0 if best == "high" else 1.0
    order = sorted(rows, key=lambda row: (sign * row[1], row[0]))
    return list(dict.fromkeys(key for key, _ in order))[:CANDIDATES]


def vector_text(values: Sequence[float]) -> str:
    """values in pgvector's text form, as app/db/load.py writes them."""
    return "[" + ",".join(repr(float(value)) for value in values) + "]"


def _own(advisor_id: str, rows: list[tuple[Any, ...]]) -> list[tuple[Any, ...]]:
    """rows, refused unless each one's first column, its advisor_id, is advisor_id's."""
    if any(row[0] != advisor_id for row in rows):
        raise GuardError("foreign_row", FOREIGN_ROW)
    return rows


def mandate_visible(conn: AdvisorConnection, advisor_id: str, mandate_id: str) -> bool:
    """Whether the advisor of the transaction has this mandate (another advisor's is not
    there under row-level security, and a row of theirs is refused: GuardError)."""
    rows = conn.execute(queries.MANDATE_VISIBLE, (mandate_id,)).fetchall()
    return bool(_own(advisor_id, rows))


def nearest_chunks(
    conn: AdvisorConnection,
    advisor_id: str,
    vector: str,
    model: str,
    revision: str,
    mandate_id: str | None = None,
) -> list[tuple[str, float]]:
    """The stored passages nearest vector, as (document id, distance), nearest first: at
    most CANDIDATES, of model and revision only, of mandate_id's documents if given."""
    if mandate_id is None:
        rows = conn.execute(queries.NEAREST_CHUNKS, (vector, model, revision)).fetchall()
    else:
        rows = conn.execute(
            queries.NEAREST_MANDATE_CHUNKS, (vector, mandate_id, model, revision)
        ).fetchall()
    return [(document, distance) for _, document, distance in _own(advisor_id, rows)]


def search(
    conn: AdvisorConnection,
    advisor_id: str,
    arguments: SearchClientDocs,
    vector: str,
    model: str,
    revision: str,
) -> list[DocumentHit]:
    """search_client_docs inside an advisor transaction, the query already embedded."""
    mandate, query = arguments.mandate_id, arguments.query
    sheets: dict[str, list[tuple[Any, ...]]] = {"english": [], "german": []}
    if mandate is None:
        documents = {
            "english": conn.execute(queries.SEARCH_DOCUMENTS_ENGLISH, (query,)).fetchall(),
            "german": conn.execute(queries.SEARCH_DOCUMENTS_GERMAN, (query,)).fetchall(),
        }
        sheets = {
            "english": conn.execute(queries.SEARCH_SHEETS_ENGLISH, (query,)).fetchall(),
            "german": conn.execute(queries.SEARCH_SHEETS_GERMAN, (query,)).fetchall(),
        }
        sheet_vectors = conn.execute(queries.NEAREST_SHEETS, (vector, model, revision)).fetchall()
    elif mandate_visible(conn, advisor_id, mandate):
        documents = {
            "english": conn.execute(
                queries.SEARCH_MANDATE_DOCUMENTS_ENGLISH, (query, mandate)
            ).fetchall(),
            "german": conn.execute(
                queries.SEARCH_MANDATE_DOCUMENTS_GERMAN, (query, mandate)
            ).fetchall(),
        }
        sheet_vectors = []
    else:
        return []
    lists = []
    for lang in ("english", "german"):
        rows = [((DOCUMENT, record), rank) for _, record, rank in _own(advisor_id, documents[lang])]
        rows += [((PRODUCT_SHEET, record), rank) for record, rank in sheets[lang]]
        lists.append(ranked(rows, best="high"))
    near = [
        ((DOCUMENT, document), distance)
        for document, distance in nearest_chunks(conn, advisor_id, vector, model, revision, mandate)
    ]
    near += [((PRODUCT_SHEET, record), distance) for record, distance in sheet_vectors]
    lists.append(ranked(near, best="low"))
    return _hits(conn, advisor_id, fuse(lists)[: arguments.limit], vector, model, revision)


def _hits(
    conn: AdvisorConnection,
    advisor_id: str,
    keys: Sequence[Key],
    vector: str,
    model: str,
    revision: str,
) -> list[DocumentHit]:
    """The hits for the fused keys, in their order."""
    documents = [record for kind, record in keys if kind == DOCUMENT]
    sheets = [record for kind, record in keys if kind == PRODUCT_SHEET]
    details: dict[str, tuple[Any, ...]] = {}
    sheet_rows: dict[str, tuple[Any, ...]] = {}
    if documents:
        # Details and the nearest passage in one statement, so one snapshot: a trust
        # never pairs with another load's passage (security review sec-2).
        rows = conn.execute(queries.DOCUMENT_HITS, (model, revision, vector, documents)).fetchall()
        details = {row[1]: row for row in _own(advisor_id, rows)}
    if sheets:
        rows = conn.execute(queries.SHEET_DETAILS, (sheets,)).fetchall()
        sheet_rows = {row[0]: row for row in rows}
    hits = []
    for kind, record in keys:
        if kind == DOCUMENT and record in details:
            _, _, mandate_id, title, lang, trust, passage = details[record]
            hits.append(
                DocumentHit(
                    kind=DOCUMENT,
                    document_id=record,
                    mandate_id=mandate_id,
                    title=title,
                    lang=lang,
                    trust=trust,
                    excerpt=passage or "",
                )
            )
        elif kind == PRODUCT_SHEET and record in sheet_rows:
            _, title, lang, trust, body = sheet_rows[record]
            hits.append(
                DocumentHit(
                    kind=PRODUCT_SHEET,
                    document_id=record,
                    mandate_id=None,
                    title=title,
                    lang=lang,
                    trust=trust,
                    excerpt=body,
                )
            )
    return hits


def portfolio(conn: AdvisorConnection, advisor_id: str, mandate_id: str) -> Portfolio | None:
    """get_portfolio inside an advisor transaction."""
    if not mandate_visible(conn, advisor_id, mandate_id):
        return None
    rows = _own(advisor_id, conn.execute(queries.PORTFOLIO_REPORT, (mandate_id,)).fetchall())
    if not rows:
        return None
    _, record, mandate, title, lang, body = rows[0]
    return Portfolio(mandate_id=mandate, document_id=record, title=title, lang=lang, report=body)


def _check(advisor: object, arguments: object, model: type[BaseModel]) -> None:
    if type(advisor) is not VerifiedAdvisor:
        raise TypeError(f"a READ handler takes a VerifiedAdvisor, not {type(advisor).__name__}")
    if type(arguments) is not model:
        raise TypeError(f"{model.__name__} expected, not {type(arguments).__name__}")


def search_client_docs(
    pool: Pool, embedder: Embedder, advisor: VerifiedAdvisor, arguments: SearchClientDocs
) -> Untrusted[list[DocumentHit]]:
    _check(advisor, arguments, SearchClientDocs)
    try:
        embedded: list[float] | None = embedder.embed_query(arguments.query)
    except TextTooLong:
        embedded = None
    if embedded is None:
        # Raised outside the except: no cause and no context, whose frames hold the
        # query (security review sec-5).
        raise ToolFailed(QUERY_TOO_LONG) from None
    vector = vector_text(embedded)
    with advisor_transaction(pool, advisor) as conn:
        hits = search(
            conn, advisor.advisor_id, arguments, vector, embedder.model_id, embedder.revision
        )
    records = tuple(hit.document_id for hit in hits)
    return Untrusted(hits, Provenance(tool=SEARCH, record_ids=records))


def get_portfolio(
    pool: Pool, advisor: VerifiedAdvisor, arguments: GetPortfolio
) -> Untrusted[Portfolio | None]:
    _check(advisor, arguments, GetPortfolio)
    with advisor_transaction(pool, advisor) as conn:
        report = portfolio(conn, advisor.advisor_id, arguments.mandate_id)
    records = () if report is None else (report.document_id,)
    return Untrusted(report, Provenance(tool=PORTFOLIO, record_ids=records))


def cited_records(pool: Pool, advisor: VerifiedAdvisor, record_ids: Sequence[str]) -> list[Cited]:
    """cited() in its own advisor transaction: POST /api/ask's citations (M1 PR 12)."""
    if type(advisor) is not VerifiedAdvisor:
        raise TypeError(f"cited_records takes a VerifiedAdvisor, not {type(advisor).__name__}")
    if not record_ids:
        return []
    with advisor_transaction(pool, advisor) as conn:
        return cited(conn, advisor.advisor_id, record_ids)


# What redeem() runs for a proposal tool (M1 PR 14): its advisor transaction's handle,
# the advisor's id, the proposal's id and the validated stored arguments in; the new
# row's id out.
ProposalHandler = Callable[[AdvisorConnection, str, str, BaseModel], str]


def _check_store(conn: object, advisor_id: object, proposal_id: object) -> None:
    if type(conn) is not AdvisorConnection:
        raise TypeError(f"a store runs in an advisor transaction, not {type(conn).__name__}")
    if type(advisor_id) is not str or type(proposal_id) is not str:
        raise TypeError("a store takes the advisor's and the proposal's ids as str")


def store_draft(
    conn: AdvisorConnection, advisor_id: str, proposal_id: str, arguments: BaseModel
) -> str:
    """draft_email, approved: the draft, stored for the advisor; nothing is sent."""
    _check_store(conn, advisor_id, proposal_id)
    if type(arguments) is not DraftEmail:
        raise TypeError(f"DraftEmail expected, not {type(arguments).__name__}")
    draft_id = secrets.token_hex(16)
    conn.execute(
        queries.INSERT_DRAFT,
        (
            advisor_id,
            draft_id,
            proposal_id,
            arguments.mandate_id,
            list(arguments.to),
            arguments.subject,
            arguments.body,
            AGENT_DRAFT,
        ),
    )
    return draft_id


def store_followup(
    conn: AdvisorConnection, advisor_id: str, proposal_id: str, arguments: BaseModel
) -> str:
    """create_followup, approved: the follow-up task, stored for the advisor."""
    _check_store(conn, advisor_id, proposal_id)
    if type(arguments) is not CreateFollowup:
        raise TypeError(f"CreateFollowup expected, not {type(arguments).__name__}")
    followup_id = secrets.token_hex(16)
    conn.execute(
        queries.INSERT_FOLLOWUP,
        (
            advisor_id,
            followup_id,
            proposal_id,
            arguments.mandate_id,
            arguments.title,
            arguments.due,
            arguments.notes,
            AGENT_FOLLOWUP,
        ),
    )
    return followup_id


def proposal_handlers() -> Mapping[str, ProposalHandler]:
    """The stores redeem() runs, by tool name; the mapping cannot be changed."""
    return MappingProxyType({DRAFT: store_draft, FOLLOWUP: store_followup})


def read_handlers(
    pool: Pool, embedder: Embedder
) -> Mapping[str, Callable[[VerifiedAdvisor, BaseModel], Untrusted[Any]]]:
    """The READ tools' handlers by tool name, bound to the app's pool and embedder; the
    mapping cannot be changed."""

    def search_handler(advisor: VerifiedAdvisor, arguments: BaseModel) -> Untrusted[Any]:
        return search_client_docs(pool, embedder, advisor, arguments)  # type: ignore[arg-type]

    def portfolio_handler(advisor: VerifiedAdvisor, arguments: BaseModel) -> Untrusted[Any]:
        return get_portfolio(pool, advisor, arguments)  # type: ignore[arg-type]

    return MappingProxyType({SEARCH: search_handler, PORTFOLIO: portfolio_handler})
