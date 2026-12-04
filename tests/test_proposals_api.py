"""The proposal routes without a database (M1 plan, PR 15; ADR 0011; the API contract).

In process, through TestClient, with a 127.0.0.1 peer and without the lifespan, so the
pool stays closed and a request that gets past the checks stops at the database (503).
The database half is tests/db/test_proposals_api.py; the panel is tests/web/.

- The login first: 401 without one, on all three routes, with the dev login on or off.
- The Origin of the two POST routes through the dev login: 403 for a missing, null or
  foreign Origin, before the route.
- The routes' own Origin check, "whatever the login" (ADR 0011): with a test login in the
  dev login's place, as M3's Entra ID will attach the advisor, a POST without exactly the
  app's own Origin is 403, and so is a Sec-Fetch-Site other than same-origin; the GET
  needs no Origin.
- One fixed 422 for a redeem body that is not exactly `{token}` with one JSON content
  type, before the gate: it echoes nothing it was sent. approve reads no body.
- The gate's answers, mapped: every ApprovalRefused is the same 409, a database that does
  not answer is 503, a guard is 500 and names its reason on the span, as POST /api/ask
  does; the answers carry exactly the contract's keys.
- Every answer is JSON with Cache-Control: no-store; GET on a POST route is 405, and a
  trailing slash is 404, never a redirect.
"""

from __future__ import annotations

import datetime
from collections.abc import Iterator
from typing import Any, ClassVar

import psycopg
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api import proposals
from app.auth.identity import attach, issue
from app.config import branding
from app.config.settings import LOOPBACK, Settings, env_name
from app.db.session import GuardError
from app.harness import approval
from app.main import create_app

PORT = 8000
BASE = f"http://{LOOPBACK}:{PORT}"
ORIGIN = {"Origin": BASE}
JSON = {**ORIGIN, "Content-Type": "application/json"}
PEER = (LOOPBACK, 50000)
MINE = branding.DEMO_MANDATE.advisor_id
PROPOSAL = "0123456789abcdef0123456789abcdef"
TOKEN = "A" * 43
LIST = proposals.ROUTE
APPROVE = f"{proposals.ROUTE}/{PROPOSAL}/approve"
REDEEM = f"{proposals.ROUTE}/{PROPOSAL}/redeem"
CANARY = "cnry-proposals-5e1b"
FOREIGN_ORIGINS = [
    None,
    "null",
    "http://localhost:8000",
    "http://127.0.0.1:8001",
    "https://127.0.0.1:8000",
    f"https://{branding.DOMAINS.attacker}",
    # Near misses (review finding T7 of #54): only the exact bytes pass.
    "http://127.0.0.1:8000/",
    "HTTP://127.0.0.1:8000",
    "http://127.0.0.1:800",
    "http://127.0.0.1:80000",
    f"http://127.0.0.1:8000.{branding.DOMAINS.attacker}",
    " http://127.0.0.1:8000",
]


def dev_settings(monkeypatch: pytest.MonkeyPatch, *, dev_auth: str = "1") -> Settings:
    monkeypatch.setenv(env_name("dev_auth"), dev_auth)
    monkeypatch.setenv(env_name("port"), str(PORT))
    return Settings(_env_file=None)


def client(app: FastAPI) -> TestClient:
    # No lifespan: the pool stays closed, so a request past the checks gets 503.
    return TestClient(app, base_url=BASE, client=PEER, raise_server_exceptions=False)


def login(test_client: TestClient, advisor_id: str = MINE) -> None:
    from app.auth import dev_shim

    test_client.cookies.clear()
    response = test_client.post(
        "/dev/login",
        content=f"advisor={advisor_id}",
        headers={**ORIGIN, "Content-Type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 200, f"login as {advisor_id}: {response.status_code}"
    assert test_client.cookies.get(dev_shim.COOKIE), "no session cookie"


class FakeLogin:
    """Attaches one advisor to every request, as a login middleware does: M3's Entra ID
    in the dev login's place. The dev login's own Origin check is not there."""

    def __init__(self, app: ASGIApp, advisor_id: str) -> None:
        self.app = app
        self.advisor_id = advisor_id

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            attach(scope, issue(self.advisor_id))
        await self.app(scope, receive, send)


@pytest.fixture
def signed_in(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """The demo advisor, signed in through the dev login."""
    test_client = client(create_app(dev_settings(monkeypatch), bind_host=LOOPBACK))
    login(test_client)
    return test_client


@pytest.fixture
def without_shim(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """The demo advisor, attached by a test login; the dev login is off."""
    app = create_app(dev_settings(monkeypatch, dev_auth="0"), bind_host=LOOPBACK)
    app.add_middleware(FakeLogin, advisor_id=MINE)
    return client(app)


def assert_json_no_store(response: Any) -> None:
    assert response.headers.get("content-type") == "application/json", response.headers
    assert response.headers.get("cache-control") == "no-store", response.headers


def redeem(test_client: TestClient, body: object = None, **kwargs: Any) -> Any:
    headers = kwargs.pop("headers", JSON)
    if body is None:
        body = {"token": TOKEN}
    if isinstance(body, (bytes, str)):
        return test_client.post(REDEEM, content=body, headers=headers, **kwargs)
    return test_client.post(REDEEM, json=body, headers=headers, **kwargs)


def closed_pool(response: Any) -> bool:
    """The request got past every check, to the closed pool."""
    return (response.status_code, response.json()) == (503, {"detail": proposals.NO_DATABASE})


# The routes are mounted.


def test_the_three_routes_are_mounted(monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app(dev_settings(monkeypatch), bind_host=LOOPBACK)
    routes = {(route.path, method) for route in app.routes for method in route.methods or ()}
    assert {
        (proposals.ROUTE, "GET"),
        (proposals.ROUTE + "/{proposal_id}/approve", "POST"),
        (proposals.ROUTE + "/{proposal_id}/redeem", "POST"),
    } <= routes, sorted(routes)


# The login, then the Origin.


@pytest.mark.parametrize("dev_auth", ["1", "0"])
def test_without_a_login_every_route_is_401(monkeypatch: pytest.MonkeyPatch, dev_auth: str) -> None:
    test_client = client(
        create_app(dev_settings(monkeypatch, dev_auth=dev_auth), bind_host=LOOPBACK)
    )
    for response in (
        test_client.get(LIST),
        test_client.post(APPROVE, headers=ORIGIN),
        redeem(test_client),
    ):
        assert response.status_code == 401, (dev_auth, response.request.url, response.status_code)
        assert_json_no_store(response)


@pytest.mark.parametrize("origin", FOREIGN_ORIGINS, ids=repr)
def test_through_the_dev_login_a_post_without_the_origin_is_403(
    signed_in: TestClient, origin: str | None
) -> None:
    headers = {"Content-Type": "application/json"}
    if origin is not None:
        headers["Origin"] = origin
    for path in (APPROVE, REDEEM):
        response = signed_in.post(path, json={"token": TOKEN}, headers=headers)
        assert response.status_code == 403, (path, response.status_code)
    # Control: the app's own Origin gets to the closed pool.
    assert closed_pool(signed_in.post(APPROVE, headers=ORIGIN))
    assert closed_pool(redeem(signed_in))


@pytest.mark.parametrize("origin", FOREIGN_ORIGINS, ids=repr)
def test_the_routes_check_the_origin_themselves(
    without_shim: TestClient, origin: str | None
) -> None:
    # ADR 0011: approve and redeem need the exact Origin whatever the login.
    headers = {"Content-Type": "application/json"}
    if origin is not None:
        headers["Origin"] = origin
    for path in (APPROVE, REDEEM):
        response = without_shim.post(path, json={"token": TOKEN}, headers=headers)
        assert response.status_code == 403, (path, response.status_code)
        assert_json_no_store(response)
    # Control: the same login, the app's own Origin: past the check, to the closed pool.
    assert closed_pool(without_shim.post(APPROVE, headers=ORIGIN))
    assert closed_pool(redeem(without_shim))


def test_two_origin_headers_are_403(without_shim: TestClient) -> None:
    headers = [("origin", BASE), ("origin", BASE), ("content-type", "application/json")]
    response = without_shim.post(APPROVE, headers=headers)
    assert response.status_code == 403, response.status_code


def test_two_fetch_site_headers_are_403(without_shim: TestClient) -> None:
    headers = [
        ("origin", BASE),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-site", "cross-site"),
    ]
    assert without_shim.post(APPROVE, headers=headers).status_code == 403


# The order of the checks (review findings T7 and X12 of #54): the login, the Origin, the
# body, the gate.


def test_without_a_login_a_foreign_origin_is_401(monkeypatch: pytest.MonkeyPatch) -> None:
    test_client = client(create_app(dev_settings(monkeypatch, dev_auth="0"), bind_host=LOOPBACK))
    foreign = {"Origin": f"https://{branding.DOMAINS.attacker}", "Content-Type": "text/plain"}
    for path in (APPROVE, REDEEM):
        response = test_client.post(path, content=b"x" * 2_048, headers=foreign)
        assert response.status_code == 401, (path, response.status_code)


def test_a_foreign_origin_comes_before_the_body(without_shim: TestClient) -> None:
    foreign = {"Origin": f"https://{branding.DOMAINS.attacker}", "Content-Type": "text/plain"}
    response = without_shim.post(REDEEM, content=b"x" * 2_048, headers=foreign)
    assert response.status_code == 403, response.status_code
    # Control: the app's Origin, the same body: now the body is refused.
    response = without_shim.post(REDEEM, content=b"x" * 2_048, headers={**foreign, **ORIGIN})
    assert response.status_code == 422, response.status_code


def test_a_forged_session_cookie_is_401(
    monkeypatch: pytest.MonkeyPatch, fake_gate: type[FakeGate]
) -> None:
    from app.auth import dev_shim

    test_client = client(create_app(dev_settings(monkeypatch), bind_host=LOOPBACK))
    login(test_client)
    real = test_client.cookies.get(dev_shim.COOKIE) or ""
    session, _, signature = real.rpartition(".")
    for forged in (f"{session}.{'0' * len(signature)}", f"x{session}.{signature}", "x.y"):
        test_client.cookies.clear()
        cookie = {"Cookie": f"{dev_shim.COOKIE}={forged}"}
        for response in (
            test_client.get(LIST, headers=cookie),
            test_client.post(APPROVE, headers={**ORIGIN, **cookie}),
            redeem(test_client, headers={**JSON, **cookie}),
        ):
            assert response.status_code == 401, (forged, response.status_code)
    assert fake_gate.seen == []


@pytest.mark.parametrize("site", ["cross-site", "same-site", "none", "same-origin, cross-site"])
def test_a_fetch_from_another_site_is_403(without_shim: TestClient, site: str) -> None:
    response = without_shim.post(APPROVE, headers={**ORIGIN, "Sec-Fetch-Site": site})
    assert response.status_code == 403, (site, response.status_code)
    # Control: same-origin, as Chromium sends it for the page's own fetch.
    control = without_shim.post(APPROVE, headers={**ORIGIN, "Sec-Fetch-Site": "same-origin"})
    assert closed_pool(control)


def test_the_list_needs_no_origin(without_shim: TestClient) -> None:
    # A GET, as /api/mandates: the login only (the cookie is SameSite=Strict, and the
    # answer is same-origin only, Cross-Origin-Resource-Policy).
    assert closed_pool(without_shim.get(LIST))
    assert closed_pool(without_shim.get(LIST, headers={"Origin": "null"}))


# One fixed 422 for a redeem body that is not {token}.

INVALID_BODIES = {
    "not json": b"{token: 1}",
    "a list": b'[{"token": "x"}]',
    "a string": b'"token"',
    "no token": b"{}",
    "an extra key": b'{"token": "' + TOKEN.encode() + b'", "proposal_id": "x"}',
    "a number": b'{"token": 7}',
    "null": b'{"token": null}',
    "a token over 128 characters": ('{"token": "' + "A" * 129 + '"}').encode(),
    "a body over 1 KiB": ('{"token": "' + TOKEN + '", "x": "' + "y" * 1_024 + '"}').encode(),
    "the canary": ('{"' + CANARY + '": "' + CANARY + '"}').encode(),
}


@pytest.mark.parametrize("body", INVALID_BODIES.values(), ids=INVALID_BODIES.keys())
def test_a_redeem_body_that_is_not_a_token_is_422(signed_in: TestClient, body: bytes) -> None:
    response = redeem(signed_in, body)
    assert response.status_code == 422, response.status_code
    assert response.json() == {"detail": proposals.INVALID}
    assert CANARY not in response.text
    assert_json_no_store(response)


@pytest.mark.parametrize(
    "content_type",
    [None, "text/plain", "application/json; charset=utf-8", "application/x-www-form-urlencoded"],
    ids=repr,
)
def test_a_redeem_of_another_content_type_is_422(
    signed_in: TestClient, content_type: str | None
) -> None:
    headers = dict(ORIGIN)
    if content_type is not None:
        headers["Content-Type"] = content_type
    response = redeem(signed_in, f'{{"token": "{TOKEN}"}}'.encode(), headers=headers)
    assert response.status_code == 422, response.status_code
    assert response.json() == {"detail": proposals.INVALID}


def test_two_content_types_are_422(signed_in: TestClient) -> None:
    headers = [("origin", BASE), ("content-type", "application/json")]
    headers.append(("content-type", "application/json"))
    response = signed_in.post(REDEEM, content=f'{{"token": "{TOKEN}"}}', headers=headers)
    assert response.status_code == 422, response.status_code


def test_a_well_formed_token_reaches_the_gate(signed_in: TestClient) -> None:
    # Control for the 422s: a token of any shape is the gate's to refuse, not the body's.
    # One of its shape goes to the database; another the gate refuses before any
    # statement, with the one 409.
    assert closed_pool(redeem(signed_in, {"token": TOKEN}))
    short = redeem(signed_in, {"token": "short"})
    assert (short.status_code, short.json()) == (409, {"detail": approval.REFUSED})
    # The body's bound is 128 characters: that many is the gate's to refuse, not a 422
    # (review finding T12 of #54); 129 is a 422 (INVALID_BODIES).
    longest = redeem(signed_in, {"token": "A" * proposals.MAX_TOKEN})
    assert (longest.status_code, longest.json()) == (409, {"detail": approval.REFUSED})


def test_a_chunked_body_over_the_bound_is_422(signed_in: TestClient) -> None:
    # No Content-Length: the bound holds as the chunks arrive (review finding T12 of #54).
    def chunks() -> Iterator[bytes]:
        yield b'{"token": "'
        for _ in range(4):
            yield b"A" * 512
        yield b'"}'

    response = signed_in.post(REDEEM, content=chunks(), headers=JSON)
    assert "content-length" not in response.request.headers
    assert (response.status_code, response.json()) == (422, {"detail": proposals.INVALID})


def test_approve_reads_no_body(signed_in: TestClient) -> None:
    # Whatever is sent along is not read: approve's only input is the path's id.
    response = signed_in.post(
        APPROVE, content=b"not json at all", headers={**ORIGIN, "Content-Type": "text/plain"}
    )
    assert closed_pool(response)


# The gate's answers, mapped.


class FakeGate:
    """Stands in for approval.Gate in the route: raises what the test sets, or answers."""

    raises: ClassVar[BaseException | None] = None
    seen: ClassVar[list[tuple[str, tuple[Any, ...]]]] = []

    def __init__(self, *args: Any) -> None:
        pass

    def _answer(self, name: str, *args: Any) -> Any:
        FakeGate.seen.append((name, args))
        if FakeGate.raises is not None:
            raise FakeGate.raises
        return None

    def pending(self, advisor: Any) -> list[approval.Pending]:
        self._answer("pending", advisor)
        return [
            approval.Pending(
                proposal_id=PROPOSAL,
                tool="draft_email",
                mandate_id=branding.DEMO_MANDATE.id,
                arguments={
                    "mandate_id": branding.DEMO_MANDATE.id,
                    "to": [f"a@{branding.DOMAINS.staff}"],
                    "subject": "s",
                    "body": "b",
                },
                state="pending",
                created_at=datetime.datetime(2026, 12, 4, 9, 30, 1, 250, tzinfo=datetime.UTC),
            )
        ]

    def approve(self, advisor: Any, proposal_id: str) -> approval.Approval:
        self._answer("approve", advisor, proposal_id)
        return approval.Approval(
            token=TOKEN, expires_at=datetime.datetime(2026, 12, 4, 9, 40, 1, tzinfo=datetime.UTC)
        )

    def redeem(self, advisor: Any, proposal_id: str, token: str) -> Any:
        self._answer("redeem", advisor, proposal_id, token)
        return approval.Redeemed(call=None, result_id="f" * 32)  # type: ignore[arg-type]


@pytest.fixture
def fake_gate(monkeypatch: pytest.MonkeyPatch) -> Iterator[type[FakeGate]]:
    monkeypatch.setattr(proposals, "Gate", FakeGate)
    FakeGate.raises = None
    FakeGate.seen = []
    yield FakeGate
    FakeGate.raises = None
    FakeGate.seen = []


def test_the_answers_carry_exactly_the_contracts_keys(
    signed_in: TestClient, fake_gate: type[FakeGate]
) -> None:
    listed = signed_in.get(LIST)
    assert listed.status_code == 200, listed.text
    assert_json_no_store(listed)
    [item] = listed.json()
    assert set(item) == {"proposal_id", "tool", "mandate_id", "arguments", "state", "created_at"}
    assert item["state"] == "pending" and item["proposal_id"] == PROPOSAL
    assert item["created_at"] == "2026-12-04T09:30:01.000250+00:00"
    approved = signed_in.post(APPROVE, headers=ORIGIN)
    assert approved.status_code == 200, approved.text
    assert_json_no_store(approved)
    assert approved.json() == {"token": TOKEN, "expires_at": "2026-12-04T09:40:01+00:00"}
    redeemed = redeem(signed_in)
    assert redeemed.status_code == 200, redeemed.text
    assert_json_no_store(redeemed)
    assert redeemed.json() == {"state": "done", "result_id": "f" * 32}
    # The gate got the path's id and the body's token, for the advisor of the login.
    names = [(name, args[1:]) for name, args in fake_gate.seen]
    assert names == [("pending", ()), ("approve", (PROPOSAL,)), ("redeem", (PROPOSAL, TOKEN))]
    assert all(args[0] == issue(MINE) for _, args in fake_gate.seen)


def test_every_refusal_is_the_same_409(signed_in: TestClient, fake_gate: type[FakeGate]) -> None:
    fake_gate.raises = approval.ApprovalRefused()
    answers = [signed_in.post(APPROVE, headers=ORIGIN), redeem(signed_in)]
    # An id of any shape goes to the gate, which refuses it the same way.
    answers.append(signed_in.post(f"{proposals.ROUTE}/not-an-id/approve", headers=ORIGIN))
    for response in answers:
        assert response.status_code == 409, response.status_code
        assert response.json() == {"detail": approval.REFUSED}
        assert_json_no_store(response)
    assert len({response.content for response in answers}) == 1


@pytest.mark.parametrize(
    "error", [psycopg.OperationalError("down"), psycopg.errors.AdminShutdown("shutdown")]
)
def test_a_database_that_does_not_answer_is_503(
    monkeypatch: pytest.MonkeyPatch, fake_gate: type[FakeGate], error: Exception
) -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    test_client = client(
        create_app(dev_settings(monkeypatch), bind_host=LOOPBACK, tracer_provider=provider)
    )
    login(test_client)
    fake_gate.raises = error
    for send in (
        lambda: test_client.get(LIST),
        lambda: test_client.post(APPROVE, headers=ORIGIN),
        lambda: redeem(test_client),
    ):
        exporter.clear()
        response = send()
        assert (response.status_code, response.json()) == (503, {"detail": proposals.NO_DATABASE})
        # Named on the span as the ask route names it (review finding T9 of #54).
        names = {f"GET {LIST}", f"POST {proposals.APPROVE_ROUTE}", f"POST {proposals.REDEEM_ROUTE}"}
        [server] = [span for span in exporter.get_finished_spans() if span.name in names]
        attributes = dict(server.attributes or {})
        assert attributes[f"{branding.SLUG}.loop.error"] == "database", attributes
        assert f"{branding.SLUG}.loop.error_cause" not in attributes


def test_any_other_failure_is_the_apps_fixed_500(
    signed_in: TestClient, fake_gate: type[FakeGate]
) -> None:
    # A store's failure propagates to the app's handler: one fixed text, nothing of the
    # error (review finding T12 of #54).
    fake_gate.raises = RuntimeError(f"{CANARY} {TOKEN}")
    for response in (
        signed_in.get(LIST),
        signed_in.post(APPROVE, headers=ORIGIN),
        redeem(signed_in),
    ):
        assert (response.status_code, response.text) == (500, "Internal Server Error")
        assert CANARY not in response.text and TOKEN not in response.text


@pytest.mark.parametrize("reason", ["foreign_row", "not_idle"])
def test_a_guard_is_500_and_named_on_the_span(
    monkeypatch: pytest.MonkeyPatch, fake_gate: type[FakeGate], reason: str
) -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    test_client = client(
        create_app(dev_settings(monkeypatch), bind_host=LOOPBACK, tracer_provider=provider)
    )
    login(test_client)
    fake_gate.raises = GuardError(reason, CANARY)
    calls = {
        f"GET {proposals.ROUTE}": lambda: test_client.get(LIST),
        f"POST {proposals.ROUTE}/{{proposal_id}}/approve": lambda: test_client.post(
            APPROVE, headers=ORIGIN
        ),
        f"POST {proposals.ROUTE}/{{proposal_id}}/redeem": lambda: redeem(test_client),
    }
    for name, send in calls.items():
        exporter.clear()
        response = send()
        assert (response.status_code, response.json()) == (500, {"detail": proposals.FAILED})
        assert CANARY not in response.text
        [server] = [span for span in exporter.get_finished_spans() if span.name == name]
        attributes = dict(server.attributes or {})
        assert attributes[f"{branding.SLUG}.loop.error"] == "guard", (name, attributes)
        assert attributes[f"{branding.SLUG}.loop.error_cause"] == reason, (name, attributes)
        dumped = "\n".join(span.to_json() for span in exporter.get_finished_spans())
        assert CANARY not in dumped


def test_get_on_a_post_route_is_405_and_a_trailing_slash_404(signed_in: TestClient) -> None:
    for path in (APPROVE, REDEEM):
        response = signed_in.get(path)
        assert response.status_code == 405, (path, response.status_code)
        assert_json_no_store(response)
    for path in (LIST + "/", APPROVE + "/", REDEEM + "/"):
        response = (
            signed_in.post(path, headers=ORIGIN) if path != LIST + "/" else signed_in.get(path)
        )
        assert response.status_code == 404, (path, response.status_code)
        assert "location" not in response.headers
    assert signed_in.post(LIST, headers=ORIGIN).status_code == 405
