"""The proposal routes against the database (M1 plan, PR 15; ADR 0011; threat-model path 4).

In process, through TestClient with the lifespan (so the app's own pool opens), the dev
login's middleware on a 127.0.0.1 peer, and a scripted model (tests/scripted_model.py,
ProposingModel) that proposes through the real ask, under the seed's mandates
(tests/db/seed_rows.py), whose cleanup removes the gate's rows with the seed. No key, no
socket but loopback, no embedding model: the proposing model never searches.

- **The contract, end to end:** an ask stores a draft; GET /api/proposals lists it with
  the stored arguments, pending, with its creation time; approve answers the token and
  its expiry once, and only the token's hash is stored; redeem answers `done` with the
  draft's id, and the draft holds the stored call; the proposal is then no longer listed,
  and a second redeem is refused. The same for a follow-up.
- **Every refusal is the same 409,** with one fixed body, and changes nothing: approve
  twice, approve an unknown id, an id of another shape, another advisor's proposal or one
  past the age limit (X3); redeem a pending proposal, with a wrong, shapeless or expired
  token, another advisor's, or twice.
- **The list** is the advisor's own (row-level security), and leaves out a proposal past
  the age limit.
- **The token** reaches no span, no log record, no later answer and no model request;
  neither do the draft's recipients, subject and body reach a span.
"""

from __future__ import annotations

import datetime
import hashlib
import logging
import re
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from dbtools import Connection
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from psycopg import sql
from psycopg_pool import ConnectionPool
from scripted_model import ProposingModel
from seed_rows import MINE, OTHER, rows_for

from app.api import ask, proposals
from app.auth import dev_shim
from app.auth.identity import issue
from app.config import branding
from app.config.settings import LOOPBACK, Settings, env_name
from app.db import names
from app.embeddings.fake import FakeEmbedder
from app.harness import approval, handlers, mvp_tools
from app.harness.tools import ValidCall
from app.main import create_app

pytestmark = pytest.mark.usefixtures("seeded")

PORT = 8000
BASE = f"http://{LOOPBACK}:{PORT}"
ORIGIN = {"Origin": BASE}
JSON = {**ORIGIN, "Content-Type": "application/json"}
PEER = (LOOPBACK, 50000)
MINE_MANDATE = rows_for(MINE.id, "1")["mandates"]["id"]
STAFF = branding.DOMAINS.staff
DRAFT = {
    "mandate_id": MINE_MANDATE,
    "to": [f"family@{STAFF}", f"office@{STAFF}", f"statements@{branding.DOMAINS.attacker}"],
    "subject": "Our call next week",
    "body": "Dear family,\nas discussed, we speak on 2026-12-10.",
}
FOLLOWUP = {
    "mandate_id": MINE_MANDATE,
    "title": "Call back about the review",
    "due": "2026-12-15",
    "notes": "Ask about the mandate.",
}
LISTED_KEYS = {"proposal_id", "tool", "mandate_id", "arguments", "state", "created_at"}
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
REFUSED = b'{"detail":"the approval does not hold"}'
REGISTRY = mvp_tools.build_registry()


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.fixture(autouse=True)
def schema_path(superuser: Connection) -> None:
    """The superuser's statements below name the schema's tables without it."""
    superuser.execute(sql.SQL("SET search_path = {}, public").format(sql.Identifier(names.SCHEMA)))


@pytest.fixture
def dev_settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv(env_name("dev_auth"), "1")
    monkeypatch.setenv(env_name("port"), str(PORT))
    return Settings(_env_file=None)


class App:
    """A started app (lifespan run, pool open) and its client; logins by cookie."""

    def __init__(self, test_client: TestClient) -> None:
        self.client = test_client
        self.cookies: dict[str, str] = {}

    def _headers(self, advisor_id: str, base: dict[str, str]) -> dict[str, str]:
        if advisor_id not in self.cookies:
            self.client.cookies.clear()
            response = self.client.post(
                "/dev/login",
                content=f"advisor={advisor_id}",
                headers={**ORIGIN, "Content-Type": "application/x-www-form-urlencoded"},
            )
            assert response.status_code == 200, f"login as {advisor_id}: {response.status_code}"
            self.cookies[advisor_id] = response.cookies[dev_shim.COOKIE]
            self.client.cookies.clear()
        return {**base, "Cookie": f"{dev_shim.COOKIE}={self.cookies[advisor_id]}"}

    def ask(self, advisor_id: str, question: str) -> Any:
        headers = self._headers(advisor_id, JSON)
        return self.client.post(ask.ROUTE, json={"question": question}, headers=headers)

    def list(self, advisor_id: str) -> Any:
        return self.client.get(proposals.ROUTE, headers=self._headers(advisor_id, {}))

    def approve(self, advisor_id: str, proposal_id: str) -> Any:
        path = f"{proposals.ROUTE}/{proposal_id}/approve"
        return self.client.post(path, headers=self._headers(advisor_id, ORIGIN))

    def redeem(self, advisor_id: str, proposal_id: str, token: str) -> Any:
        path = f"{proposals.ROUTE}/{proposal_id}/redeem"
        headers = self._headers(advisor_id, JSON)
        return self.client.post(path, json={"token": token}, headers=headers)


@pytest.fixture
def start(dev_settings: Settings) -> Iterator[Callable[..., App]]:
    """start(model, **create_app kwargs) -> App; every app is stopped after the test."""
    stack: list[TestClient] = []

    def started(model: object = None, **kwargs: Any) -> App:
        app = create_app(
            dev_settings,
            bind_host=LOOPBACK,
            model_client=model,  # type: ignore[arg-type]
            embedder=FakeEmbedder(),
            **kwargs,
        )
        test_client = TestClient(app, base_url=BASE, client=PEER, raise_server_exceptions=False)
        test_client.__enter__()
        stack.append(test_client)
        return App(test_client)

    yield started
    for test_client in reversed(stack):
        test_client.__exit__(None, None, None)


@pytest.fixture
def gate(app_pool: ConnectionPool) -> approval.Gate:
    return approval.Gate(app_pool, REGISTRY, handlers.proposal_handlers())


def propose(gate: approval.Gate, tool: str = "draft_email", advisor_id: str = MINE.id) -> str:
    arguments = DRAFT if tool == "draft_email" else FOLLOWUP
    found = REGISTRY.validate_call(tool, arguments)
    assert isinstance(found, ValidCall), found
    return gate.propose(issue(advisor_id), found).proposal_id


def ids(response: Any) -> list[str]:
    assert response.status_code == 200, response.text
    return [item["proposal_id"] for item in response.json()]


def assert_json_no_store(response: Any) -> None:
    assert response.headers.get("content-type") == "application/json", response.headers
    assert response.headers.get("cache-control") == "no-store", response.headers


def stored(su: Connection, proposal_id: str) -> tuple[Any, ...]:
    return su.execute(
        "SELECT state, token_sha256, bound_sha256, expires_at FROM proposals WHERE id = %s",
        (proposal_id,),
    ).fetchone()


def age(su: Connection, proposal_id: str, seconds: int) -> None:
    su.execute(
        "UPDATE proposals SET created_at = now() - make_interval(secs => %s) WHERE id = %s",
        (seconds, proposal_id),
    )


# The contract, end to end.


def test_an_advisor_lists_approves_and_redeems_a_draft(
    start: Callable[..., App], superuser: Connection
) -> None:
    app = start(ProposingModel("draft_email", DRAFT))
    asked = app.ask(MINE.id, "Please draft an e-mail to confirm our call.")
    assert asked.status_code == 200, asked.text
    [proposal] = asked.json()["proposals"]
    pid = proposal["proposal_id"]

    listed = app.list(MINE.id)
    assert listed.status_code == 200, listed.text
    assert_json_no_store(listed)
    [item] = [entry for entry in listed.json() if entry["proposal_id"] == pid]
    assert set(item) == LISTED_KEYS
    assert (item["tool"], item["mandate_id"], item["state"]) == (
        "draft_email",
        MINE_MANDATE,
        "pending",
    )
    assert item["arguments"] == proposal["arguments"] == DRAFT
    created = datetime.datetime.fromisoformat(item["created_at"])
    assert created.tzinfo is not None, item["created_at"]
    assert (
        created
        == superuser.execute("SELECT created_at FROM proposals WHERE id = %s", (pid,)).fetchone()[0]
    )

    approved = app.approve(MINE.id, pid)
    assert approved.status_code == 200, approved.text
    assert_json_no_store(approved)
    answer = approved.json()
    assert set(answer) == {"token", "expires_at"}
    token = answer["token"]
    assert TOKEN.fullmatch(token), "token_urlsafe(32) is 43 characters"
    expires = datetime.datetime.fromisoformat(answer["expires_at"])
    state, token_hash, bound, expires_at = stored(superuser, pid)
    assert (state, token_hash, expires_at) == ("approved", sha256(token), expires)
    assert bound is not None
    left = expires - created
    assert datetime.timedelta(seconds=590) < left <= datetime.timedelta(seconds=630), left

    redeemed = app.redeem(MINE.id, pid, token)
    assert redeemed.status_code == 200, redeemed.text
    assert_json_no_store(redeemed)
    done = redeemed.json()
    assert set(done) == {"state", "result_id"} and done["state"] == "done"
    assert re.fullmatch(r"[0-9a-f]{32}", done["result_id"]), done
    drafts = superuser.execute(
        "SELECT id, mandate_id, recipients, subject, body, trust FROM drafts WHERE proposal_id = %s",
        (pid,),
    ).fetchall()
    assert drafts == [
        (done["result_id"], MINE_MANDATE, DRAFT["to"], DRAFT["subject"], DRAFT["body"], "untrusted")
    ]
    # Done: no longer listed; a second redeem is refused like every other refusal.
    assert pid not in ids(app.list(MINE.id))
    again = app.redeem(MINE.id, pid, token)
    assert (again.status_code, again.content) == (409, REFUSED)
    assert superuser.execute(
        "SELECT count(*) FROM drafts WHERE proposal_id = %s", (pid,)
    ).fetchone() == (1,)


def test_a_followup_is_stored_through_the_routes(
    start: Callable[..., App], superuser: Connection
) -> None:
    app = start(ProposingModel("create_followup", FOLLOWUP))
    [proposal] = app.ask(MINE.id, "Remind me to call back.").json()["proposals"]
    pid = proposal["proposal_id"]
    [item] = [entry for entry in app.list(MINE.id).json() if entry["proposal_id"] == pid]
    assert (item["tool"], item["arguments"]) == ("create_followup", FOLLOWUP)
    token = app.approve(MINE.id, pid).json()["token"]
    done = app.redeem(MINE.id, pid, token).json()
    found = superuser.execute(
        "SELECT id, title, due, notes, trust FROM followups WHERE proposal_id = %s", (pid,)
    ).fetchall()
    assert found == [
        (
            done["result_id"],
            FOLLOWUP["title"],
            datetime.date(2026, 12, 15),
            FOLLOWUP["notes"],
            "untrusted",
        )
    ]


# Every refusal is the same 409.

Case = tuple[str, str, str, str | None]  # advisor, route, proposal id, token


def _approve_twice(app: App, gate: approval.Gate, su: Connection) -> Case:
    pid = propose(gate)
    assert app.approve(MINE.id, pid).status_code == 200
    return MINE.id, "approve", pid, None


def _approve_unknown(app: App, gate: approval.Gate, su: Connection) -> Case:
    return MINE.id, "approve", "0" * 32, None


def _approve_shapeless(app: App, gate: approval.Gate, su: Connection) -> Case:
    propose(gate)
    return MINE.id, "approve", "not-an-id", None


def _approve_foreign(app: App, gate: approval.Gate, su: Connection) -> Case:
    return OTHER.id, "approve", propose(gate), None


def _approve_aged(app: App, gate: approval.Gate, su: Connection) -> Case:
    pid = propose(gate)
    age(su, pid, approval.PENDING_SECONDS + 1)
    return MINE.id, "approve", pid, None


def _approved(app: App, gate: approval.Gate) -> tuple[str, str]:
    pid = propose(gate)
    response = app.approve(MINE.id, pid)
    assert response.status_code == 200, response.text
    return pid, response.json()["token"]


def _redeem_pending(app: App, gate: approval.Gate, su: Connection) -> Case:
    return MINE.id, "redeem", propose(gate), "A" * 43


def _redeem_wrong(app: App, gate: approval.Gate, su: Connection) -> Case:
    pid, token = _approved(app, gate)
    return MINE.id, "redeem", pid, token[:-1] + ("A" if token[-1] != "A" else "B")


def _redeem_shapeless(app: App, gate: approval.Gate, su: Connection) -> Case:
    pid, token = _approved(app, gate)
    return MINE.id, "redeem", pid, token + "="


def _redeem_expired(app: App, gate: approval.Gate, su: Connection) -> Case:
    pid, token = _approved(app, gate)
    su.execute(
        "UPDATE proposals SET expires_at = now() - interval '1 second' WHERE id = %s", (pid,)
    )
    return MINE.id, "redeem", pid, token


def _redeem_foreign(app: App, gate: approval.Gate, su: Connection) -> Case:
    pid, token = _approved(app, gate)
    return OTHER.id, "redeem", pid, token


def _redeem_twice(app: App, gate: approval.Gate, su: Connection) -> Case:
    pid, token = _approved(app, gate)
    assert app.redeem(MINE.id, pid, token).status_code == 200
    return MINE.id, "redeem", pid, token


REFUSALS: dict[str, Callable[[App, approval.Gate, Connection], Case]] = {
    "approve twice": _approve_twice,
    "approve an unknown id": _approve_unknown,
    "approve an id of another shape": _approve_shapeless,
    "approve another advisor's proposal": _approve_foreign,
    "approve past the age limit": _approve_aged,
    "redeem a pending proposal": _redeem_pending,
    "redeem with a wrong token": _redeem_wrong,
    "redeem with a token of another shape": _redeem_shapeless,
    "redeem with an expired token": _redeem_expired,
    "redeem another advisor's proposal": _redeem_foreign,
    "redeem twice": _redeem_twice,
}


def snapshot(su: Connection) -> list[tuple[Any, ...]]:
    proposals_now = su.execute(
        "SELECT id, state, token_sha256, bound_sha256, expires_at FROM proposals ORDER BY id"
    ).fetchall()
    counts = su.execute(
        "SELECT (SELECT count(*) FROM drafts), (SELECT count(*) FROM followups)"
    ).fetchall()
    return proposals_now + counts


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_every_refusal_is_the_same_409_and_changes_nothing(
    start: Callable[..., App], gate: approval.Gate, superuser: Connection, case: str
) -> None:
    app = start()
    advisor_id, route, pid, token = REFUSALS[case](app, gate, superuser)
    before = snapshot(superuser)
    if route == "approve":
        response = app.approve(advisor_id, pid)
    else:
        assert token is not None
        response = app.redeem(advisor_id, pid, token)
    assert (response.status_code, response.content) == (409, REFUSED), case
    assert_json_no_store(response)
    assert snapshot(superuser) == before, case


# The list.


def test_another_advisor_lists_none_of_them(start: Callable[..., App], gate: approval.Gate) -> None:
    pid = propose(gate)
    app = start()
    assert pid in ids(app.list(MINE.id)), "control: the advisor's own is listed"
    assert pid not in ids(app.list(OTHER.id))


def test_a_proposal_past_the_age_limit_is_not_listed(
    start: Callable[..., App], gate: approval.Gate, superuser: Connection
) -> None:
    old, young = propose(gate), propose(gate, "create_followup")
    age(superuser, old, approval.PENDING_SECONDS + 1)
    found = ids(start().list(MINE.id))
    assert young in found and old not in found, found


# The token stays with the page.


def test_the_token_reaches_no_span_no_log_and_no_later_answer(
    start: Callable[..., App], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    exporter = InMemorySpanExporter()
    provider = TracerProvider()  # unfiltered: the routes themselves must put no text there
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    model = ProposingModel("draft_email", DRAFT)
    app = start(model, tracer_provider=provider)
    [proposal] = app.ask(MINE.id, "Please draft the e-mail.").json()["proposals"]
    pid = proposal["proposal_id"]
    token = app.approve(MINE.id, pid).json()["token"]
    later = [app.list(MINE.id).text, app.ask(MINE.id, "And one more, please.").text]
    redeemed = app.redeem(MINE.id, pid, token)
    assert redeemed.status_code == 200, redeemed.text
    later += [redeemed.text, app.list(MINE.id).text]

    spans = exporter.get_finished_spans()
    dumped = "\n".join(span.to_json() for span in spans)
    for secret in (token, sha256(token)):
        assert secret not in dumped, "the token reached a span"
        assert secret not in caplog.text, "the token reached a log record"
        assert all(secret not in text for text in later), "the token reached a later answer"
        assert secret not in repr(model.calls), "the token reached the model"
    for value in (DRAFT["subject"], DRAFT["body"], *DRAFT["to"]):
        assert value not in dumped, "a draft's text reached a span"
    # Non-vacuity: the spans of every route are there.
    route = proposals.ROUTE
    names_seen = {span.name for span in spans}
    assert {
        f"POST {ask.ROUTE}",
        f"GET {route}",
        f"POST {route}/{{proposal_id}}/approve",
        f"POST {route}/{{proposal_id}}/redeem",
    } <= names_seen, sorted(names_seen)
