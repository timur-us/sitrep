"""The proposal routes (M1 plan, PR 15; ADR 0011; threat-model path 4): the advisor sees
what would run, and approves it.

The API contract (docs/plans/m1-mvp-core.md) and PR 15's amendment of 2026-12-04 (X3):
- GET /api/proposals -> [{proposal_id, tool, mandate_id, arguments, state, created_at}]:
  the gate's pending(), the advisor's own pending proposals stored less than
  approval.PENDING_SECONDS ago, newest first, at most approval.LISTED, the arguments as
  stored and created_at in ISO 8601 with its offset. The page lists only those its
  answer returned (app/web/static/app.js).
- POST /api/proposals/{proposal_id}/approve -> {token, expires_at}: the gate's approve();
  the token is in this answer once, and in nothing else.
- POST /api/proposals/{proposal_id}/redeem {token} -> {state: "done", result_id}: the
  gate's redeem(), which runs the stored call once.

A request meets, in this order:
1. The login (401, current_advisor()) and, with the dev login, the shim's Host and
   Origin checks (400, 403), which run before any route (app/auth/dev_shim.py).
2. For the two POST routes, their own Origin check (403), whatever the login (ADR 0011):
   exactly one Origin, equal to the app's own (http:// and a Host the app answers, as
   settings.allowed_host_values lists them; M3 sets the scheme with the Azure host), and
   a Sec-Fetch-Site, when sent, of exactly same-origin. It proves that a request carries
   the app's Origin, not that the page sent it: a local process with the session can send
   the same headers. The GET needs the login only, as /api/mandates does: the session
   cookie is SameSite=Strict, and no CORS header lets another origin read the answer.
3. For redeem, the body (422, one fixed body that echoes nothing): exactly one
   Content-Type of exactly application/json, at most MAX_BODY bytes as they arrive, and a
   JSON object of exactly `token`, a string of at most MAX_TOKEN characters. approve reads
   no body: the path's id is its only input.
4. The gate (app/harness/approval.py) on the app's pool, in the advisor's own
   transactions. Every refusal, approve's and redeem's alike, is one 409 with
   approval.REFUSED, whatever failed, an id or a token of another shape included. A
   database that does not answer is 503. A GuardError is 500, its kind and reason named on
   the span as POST /api/ask names its own (tracing.LOOP's error keys), so M2's alarm on
   a broken boundary sees it too. Any other failure, a store's included, is the app's 500.

Nothing is logged, and no span carries the token or a proposal's arguments. Every answer
is JSON with Cache-Control: no-store (app/http/security_headers.py). No rate limit on
these routes yet (threat-model path 8: a limit on every route is M2's or M3's).

The routes are sync, so FastAPI runs them in its thread pool and the blocking pool and
driver never hold the event loop; the redeem body is read first, in an async dependency.
mount() adds them to the app itself, not through an included router, so the route list
and the no-redirect scan see them. tests/test_approval_scope.py names this file as the one
caller of approve() and redeem().
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from opentelemetry import trace
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.auth.identity import VerifiedAdvisor, current_advisor
from app.config.settings import Settings
from app.db.session import GuardError
from app.harness import loop
from app.harness.approval import REFUSED, ApprovalRefused, Gate
from app.harness.handlers import proposal_handlers
from app.observability import tracing

ROUTE = "/api/proposals"
APPROVE_ROUTE = ROUTE + "/{proposal_id}/approve"
REDEEM_ROUTE = ROUTE + "/{proposal_id}/redeem"
CONTENT_TYPE = "application/json"
# Bytes: {"token": "<43 characters>"} is 55; a token of MAX_TOKEN characters, every one
# escaped as \uXXXX, is under 800.
MAX_BODY = 1_024
MAX_TOKEN = 128
SAME_ORIGIN = b"same-origin"

# The fixed bodies: each names the reason, never a value.
INVALID = "invalid request"
FORBIDDEN = "forbidden"
NO_DATABASE = "database unavailable"
FAILED = "the request failed"

# The gate's failures that are not refusals -> their status and body, as POST /api/ask's.
STATUS: Mapping[str, tuple[int, str]] = MappingProxyType(
    {"database": (503, NO_DATABASE), "guard": (500, FAILED)}
)


class RedeemRequest(BaseModel):
    """The body of a redeem; strict, so a number is not a token."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    token: str = Field(max_length=MAX_TOKEN)


def own_origins(settings: Settings) -> frozenset[bytes]:
    """The Origin values of the app's own pages: http:// and each Host it answers."""
    return frozenset(f"http://{value}".encode("ascii") for value in settings.allowed_host_values)


def _values(request: Request, name: bytes) -> list[bytes]:
    return [value for key, value in request.scope["headers"] if key == name]


async def same_origin_advisor(
    request: Request, advisor: Annotated[VerifiedAdvisor, Depends(current_advisor)]
) -> VerifiedAdvisor:
    """The login's advisor (401 otherwise), for a request that carries the app's own
    Origin (403 otherwise): ADR 0011's exact Origin, whatever the login."""
    origins = _values(request, b"origin")
    if len(origins) != 1 or origins[0] not in request.app.state.page_origins:
        raise HTTPException(status_code=403, detail=FORBIDDEN)
    site = _values(request, b"sec-fetch-site")
    if site and site != [SAME_ORIGIN]:
        raise HTTPException(status_code=403, detail=FORBIDDEN)
    return advisor


def _invalid() -> HTTPException:
    return HTTPException(status_code=422, detail=INVALID)


async def redeem_token(request: Request) -> str:
    """The body's token, or one fixed 422 that repeats nothing it was sent."""
    if request.headers.getlist("content-type") != [CONTENT_TYPE]:
        raise _invalid()
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise _invalid()
    found: RedeemRequest | None
    try:
        found = RedeemRequest.model_validate_json(body)
    except ValidationError:
        found = None
    # Raised outside the except: pydantic's errors quote the input.
    if found is None:
        raise _invalid()
    return found.token


def _gate(request: Request) -> Gate:
    return Gate(request.app.state.pool, loop.registry(), proposal_handlers())


def _failed(kind: str, cause: str | None = None) -> HTTPException:
    """The fixed answer for a database that does not answer or a guard, named on the
    request's span as POST /api/ask names its own: the kind, and a guard's reason."""
    span = trace.get_current_span()
    if span.is_recording():
        span.set_attribute(tracing.LOOP["error"], kind)
        if cause is not None:
            span.set_attribute(tracing.LOOP["error_cause"], cause)
    status, detail = STATUS[kind]
    return HTTPException(status_code=status, detail=detail)


def _refused() -> HTTPException:
    return HTTPException(status_code=409, detail=REFUSED)


# The routes are sync: FastAPI runs them in its thread pool (the module docstring says
# why). Each catches the gate's failures and raises the fixed answer outside the except,
# so neither the driver's error nor the gate's carries on as its cause or context.


def list_proposals(
    request: Request, advisor: Annotated[VerifiedAdvisor, Depends(current_advisor)]
) -> JSONResponse:
    failure: HTTPException | None = None
    listed = []
    try:
        listed = _gate(request).pending(advisor)
    except psycopg.OperationalError:  # PoolTimeout and PoolClosed too
        failure = _failed("database")
    except GuardError as error:
        failure = _failed("guard", error.reason)
    if failure is not None:
        raise failure
    return JSONResponse(
        [
            {
                "proposal_id": item.proposal_id,
                "tool": item.tool,
                "mandate_id": item.mandate_id,
                "arguments": dict(item.arguments),
                "state": item.state,
                "created_at": item.created_at.isoformat(),
            }
            for item in listed
        ]
    )


def post_approve(
    request: Request,
    proposal_id: str,
    advisor: Annotated[VerifiedAdvisor, Depends(same_origin_advisor)],
) -> JSONResponse:
    failure: HTTPException | None = None
    approval = None
    try:
        approval = _gate(request).approve(advisor, proposal_id)
    except ApprovalRefused:
        failure = _refused()
    except psycopg.OperationalError:
        failure = _failed("database")
    except GuardError as error:
        failure = _failed("guard", error.reason)
    if failure is not None or approval is None:
        raise failure or _refused()
    return JSONResponse({"token": approval.token, "expires_at": approval.expires_at.isoformat()})


def post_redeem(
    request: Request,
    proposal_id: str,
    advisor: Annotated[VerifiedAdvisor, Depends(same_origin_advisor)],
    token: Annotated[str, Depends(redeem_token)],
) -> JSONResponse:
    failure: HTTPException | None = None
    redeemed = None
    try:
        redeemed = _gate(request).redeem(advisor, proposal_id, token)
    except ApprovalRefused:
        failure = _refused()
    except psycopg.OperationalError:
        failure = _failed("database")
    except GuardError as error:
        failure = _failed("guard", error.reason)
    if failure is not None or redeemed is None:
        raise failure or _refused()
    return JSONResponse({"state": "done", "result_id": redeemed.result_id})


def mount(app: FastAPI, settings: Settings) -> None:
    """Adds the three routes to the app itself, and the app's own origins for the check of
    the two POST routes."""
    app.state.page_origins = own_origins(settings)
    app.add_api_route(ROUTE, list_proposals, methods=["GET"], response_class=JSONResponse)
    app.add_api_route(APPROVE_ROUTE, post_approve, methods=["POST"], response_class=JSONResponse)
    app.add_api_route(REDEEM_ROUTE, post_redeem, methods=["POST"], response_class=JSONResponse)
