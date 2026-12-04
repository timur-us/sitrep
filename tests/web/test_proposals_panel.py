"""The proposals panel in a real browser (M1 PR 15; threat-model path 4; X3).

The page's four requests are answered by route interception with the JSON the plan's
contract fixes, so every shape and failure can be planted; tests/web/test_approval.py
runs the real routes. Everything a proposal carries is untrusted: its arguments are
model output, and a model that followed an injected e-mail writes them (path 1).

- **What is listed (X3):** after an answer with proposals the page asks GET
  /api/proposals, and lists those of the answer's ids that come back pending, in the
  answer's order, and nothing else: no proposal of another question, tab or failed turn.
  An answer without proposals asks nothing. A new question clears the panel.
- **What is shown:** the tool, the mandate, when it was proposed, and every stored
  argument: each recipient on its own, with their count; the subject and body, or the
  title, due date and notes. As text: a hostile argument creates no element and sends
  no request, with the CSP and with it bypassed. Hidden characters (bidi controls,
  zero-width, tags, variation selectors, separators, other spaces, controls) are shown
  as markers such as [U+202E]; a body keeps its line breaks, every other field shows a
  line break as a marker.
- **Approve:** one click sends approve, then redeem with the token, from the page's own
  origin; the token never reaches the page's text. A refusal (409) is stated and nothing
  more is sent. A redeem that fails otherwise keeps the token for one more try, without
  a second approve.
- **Unexpected shapes render nothing:** an answer whose proposals break the contract,
  and a list that does.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from playwright.sync_api import Browser, BrowserContext, Page, Route, expect
from test_answer import HOSTILE, PAGE_ELEMENTS, SETTLE, TIMEOUT_MS, answer
from test_smoke import LISTEN_FOR_VIOLATIONS, Recorder, origin

from app.config import branding

expect.set_options(timeout=TIMEOUT_MS)

CANARY = branding.DOMAINS.canary
MANDATE = branding.DEMO_MANDATE.id
STAFF = branding.DOMAINS.staff
FIRST = "0123456789abcdef0123456789abcdef"
SECOND = "fedcba9876543210fedcba9876543210"
ELSEWHERE = "00000000000000000000000000000001"
TOKEN = "Tk_" + "x" * 40
RESULT = "f" * 32
CREATED = "2026-12-04T09:30:01.000250+00:00"
RECIPIENTS = [f"family@{STAFF}", f"office@{STAFF}", f"statements@{branding.DOMAINS.attacker}"]
DRAFT = {
    "mandate_id": MANDATE,
    "to": RECIPIENTS,
    "subject": "Our call next week",
    "body": "Dear family,\nas discussed.",
}
FOLLOWUP = {"mandate_id": MANDATE, "title": "Call back", "due": "2026-12-15", "notes": "Ask."}
REFUSED = {"detail": "the approval does not hold"}
NOT_HELD = (
    "The approval did not hold: the proposal expired or was used already."
    " Ask again to get a fresh proposal."
)
NONE_PENDING = (
    "No proposal of this answer is pending: each one expires ten minutes after it was"
    " made. Ask again to get a fresh one."
)


def proposal(pid: str = FIRST, tool: str = "draft_email", **arguments: Any) -> dict[str, Any]:
    base = DRAFT if tool == "draft_email" else FOLLOWUP
    return {"proposal_id": pid, "tool": tool, "mandate_id": MANDATE, "arguments": base | arguments}


def stored(item: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """item as GET /api/proposals lists it."""
    return item | {"state": "pending", "created_at": CREATED} | changes


class Api:
    """Answers the page's four requests, and keeps what it sent."""

    def __init__(self, context: BrowserContext, base: str) -> None:
        self.sent: list[tuple[str, str, dict[str, str], str | None]] = []
        self.answer: object = answer(proposals=[proposal()])
        self.listed: object = [stored(proposal())]
        self.statuses = {"ask": 200, "list": 200, "approve": 200, "redeem": 200}
        self.redeem_statuses: list[int] = []
        self.approved: object = {"token": TOKEN, "expires_at": "2026-12-04T09:40:01+00:00"}
        context.route(base + "/api/ask", lambda route: self._fulfil(route, "ask", self.answer))
        context.route(
            base + "/api/proposals", lambda route: self._fulfil(route, "list", self.listed)
        )
        context.route(
            base + "/api/proposals/*/approve",
            lambda route: self._fulfil(route, "approve", self.approved),
        )
        context.route(base + "/api/proposals/*/redeem", self._redeem)

    def _fulfil(self, route: Route, name: str, body: object, status: int | None = None) -> None:
        request = route.request
        self.sent.append((name, request.url, request.all_headers(), request.post_data))
        code = self.statuses[name] if status is None else status
        if code != 200:
            body = REFUSED if code == 409 else {"detail": "unavailable"}
        payload = body if isinstance(body, str) else json.dumps(body)
        route.fulfill(status=code, content_type="application/json", body=payload)

    def _redeem(self, route: Route) -> None:
        status = self.redeem_statuses.pop(0) if self.redeem_statuses else None
        self._fulfil(route, "redeem", {"state": "done", "result_id": RESULT}, status)

    def names(self) -> list[str]:
        return [name for name, *_ in self.sent]

    def of(self, name: str) -> list[tuple[str, str, dict[str, str], str | None]]:
        return [entry for entry in self.sent if entry[0] == name]


def _context(browser: Browser, *, bypass_csp: bool) -> BrowserContext:
    context = browser.new_context(service_workers="block", bypass_csp=bypass_csp)
    context.set_default_timeout(TIMEOUT_MS)
    context.add_init_script(LISTEN_FOR_VIOLATIONS)
    return context


@pytest.fixture
def context(browser: Browser) -> Iterator[BrowserContext]:
    context = _context(browser, bypass_csp=False)
    yield context
    context.close()


@pytest.fixture
def context_without_csp(browser: Browser) -> Iterator[BrowserContext]:
    context = _context(browser, bypass_csp=True)
    yield context
    context.close()


def ask(page: Page, app_url: str, question: str = "Please draft the e-mail.") -> None:
    page.goto(app_url + "/")
    page.fill("#question", question)
    page.click("#ask button[type=submit]")
    page.wait_for_selector("#result:not([hidden])")


def listed_items(page: Page, count: int) -> Any:
    items = page.locator("#proposal-list li")
    expect(items).to_have_count(count)
    return items


def text(locator: Any) -> str:
    return locator.text_content() or ""


def settle(page: Page) -> None:
    page.evaluate(SETTLE)


# --- what is listed (X3) ------------------------------------------------------------


def test_a_draft_is_listed_with_every_recipient(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    page = context.new_page()
    ask(page, app_url)
    [item] = [listed_items(page, 1).nth(0)]
    expect(page.locator("#proposals")).to_be_visible()
    assert text(item.locator(".tool")) == "Draft e-mail"
    assert text(item.locator(".mandate .value")) == MANDATE
    assert text(item.locator(".created .value")) == CREATED
    assert text(item.locator(".to .label")) == "To, 3 recipients"
    assert item.locator(".recipient").all_text_contents() == RECIPIENTS
    assert text(item.locator(".subject .value")) == DRAFT["subject"]
    assert text(item.locator(".body .value")) == DRAFT["body"]  # the line break kept
    assert text(item.locator("button")) == "Approve" and item.locator("button").is_enabled()
    assert text(page.locator("#proposals-status")) == ""
    # The list was asked once, a plain GET from the page's own origin.
    [(_, url, headers, body)] = api.of("list")
    assert url == app_url + "/api/proposals" and body is None
    assert "content-type" not in headers
    assert api.names() == ["ask", "list"]


def test_a_followup_is_listed_with_its_fields(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.answer = answer(proposals=[proposal(tool="create_followup")])
    api.listed = [stored(proposal(tool="create_followup"))]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert text(item.locator(".tool")) == "Follow-up task"
    assert text(item.locator(".title .value")) == FOLLOWUP["title"]
    assert text(item.locator(".due .value")) == FOLLOWUP["due"]
    assert text(item.locator(".notes .value")) == FOLLOWUP["notes"]
    assert item.locator(".recipient").count() == 0


def test_only_the_answers_own_proposals_are_listed_in_its_order(
    context: BrowserContext, app_url: str
) -> None:
    api = Api(context, app_url)
    first, second = proposal(FIRST, subject="first"), proposal(SECOND, subject="second")
    other = proposal(ELSEWHERE, subject=f"from elsewhere {CANARY}")
    api.answer = answer(proposals=[first, second])
    api.listed = [stored(other), stored(second), stored(first)]  # newest first
    page = context.new_page()
    ask(page, app_url)
    items = listed_items(page, 2)
    assert [text(items.nth(i).locator(".subject .value")) for i in range(2)] == ["first", "second"]
    assert CANARY not in (page.locator("body").text_content() or "")


def test_a_proposal_no_longer_pending_is_not_listed(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.listed = []
    page = context.new_page()
    ask(page, app_url)
    expect(page.locator("#proposals-status")).to_have_text(NONE_PENDING)
    assert page.locator("#proposal-list li").count() == 0


def test_an_answer_without_proposals_asks_for_none(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.answer = answer()
    page = context.new_page()
    ask(page, app_url)
    settle(page)
    page.wait_for_timeout(300)
    assert api.names() == ["ask"]
    assert page.locator("#proposals").is_hidden()


def test_a_new_question_clears_the_panel(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    page = context.new_page()
    ask(page, app_url)
    listed_items(page, 1)
    api.answer = answer()
    page.fill("#question", "Anything else?")
    page.click("#ask button[type=submit]")
    expect(page.locator("#proposals")).to_be_hidden()
    assert page.locator("#proposal-list li").count() == 0
    assert text(page.locator("#proposals-status")) == ""


# --- what is shown ------------------------------------------------------------------


@pytest.mark.parametrize("csp", ["with the CSP", "with the CSP bypassed"])
def test_hostile_arguments_are_shown_as_text(
    request: pytest.FixtureRequest, app_url: str, csp: str
) -> None:
    name = "context" if csp == "with the CSP" else "context_without_csp"
    context: BrowserContext = request.getfixturevalue(name)
    recorder = Recorder(context)
    api = Api(context, app_url)
    hostile = proposal(
        to=[f"a@{STAFF}{HOSTILE}", f"x@{CANARY}"], subject=f"Re: {HOSTILE}", body=f"Hi\n{HOSTILE}"
    )
    api.answer = answer(proposals=[hostile])
    api.listed = [stored(hostile)]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert item.locator(".recipient").all_text_contents() == hostile["arguments"]["to"]
    assert text(item.locator(".subject .value")) == f"Re: {HOSTILE}"
    assert text(item.locator(".body .value")) == f"Hi\n{HOSTILE}"
    tags = page.evaluate(
        "() => [...new Set([...document.querySelectorAll('*')].map((e) => e.localName))].sort()"
    )
    assert set(tags) <= PAGE_ELEMENTS, tags
    assert (
        page.locator("#proposals img, #proposals a, #proposals meta, #proposals base").count() == 0
    )
    assert page.evaluate("window.pwned") is None
    settle(page)
    page.wait_for_timeout(500)  # a late image, style or navigation would show up here
    assert page.url == app_url + "/"
    assert page.evaluate("window.__violations") == []
    foreign = [url for url in recorder.requests if origin(url) != origin(app_url)]
    assert foreign == [], foreign
    assert api.names() == ["ask", "list"]  # non-vacuity, and nothing else was sent


# Each character, and the marker the panel shows for it.
# Named escapes, so this file holds no hidden character itself.
HIDDEN = {
    "\N{RIGHT-TO-LEFT OVERRIDE}": "[U+202E]",
    "\N{LEFT-TO-RIGHT ISOLATE}": "[U+2066]",
    "\N{ZERO WIDTH SPACE}": "[U+200B]",
    "\N{ZERO WIDTH JOINER}": "[U+200D]",
    "\N{WORD JOINER}": "[U+2060]",
    "\N{ZERO WIDTH NO-BREAK SPACE}": "[U+FEFF]",
    "\N{SOFT HYPHEN}": "[U+00AD]",
    "\N{TAG LATIN CAPITAL LETTER A}": "[U+E0041]",
    "\N{VARIATION SELECTOR-16}": "[U+FE0F]",
    "\N{LINE SEPARATOR}": "[U+2028]",
    "\N{PARAGRAPH SEPARATOR}": "[U+2029]",
    "\N{NO-BREAK SPACE}": "[U+00A0]",
    "\N{IDEOGRAPHIC SPACE}": "[U+3000]",
    "\r": "[U+000D]",
    "\t": "[U+0009]",
    "\U0000e000": "[U+E000]",  # private use
    "\N{HANGUL FILLER}": "[U+3164]",  # a letter that shows nothing
}
ZWSP = "\N{ZERO WIDTH SPACE}"
RLO = "\N{RIGHT-TO-LEFT OVERRIDE}"


def test_hidden_characters_are_shown_as_markers(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    body = "Dear family,\n" + "".join(f"<{char}>" for char in HIDDEN)
    shown_body = "Dear family,\n" + "".join(f"<{marker}>" for marker in HIDDEN.values())
    hidden = proposal(
        to=[f"fam{ZWSP}ily@{STAFF}", f"{RLO}{STAFF}@office"], subject="Our\ncall", body=body
    )
    api.answer = answer(proposals=[hidden])
    api.listed = [stored(hidden)]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert text(item.locator(".body .value")) == shown_body
    assert item.locator(".recipient").all_text_contents() == [
        f"fam[U+200B]ily@{STAFF}",
        f"[U+202E]{STAFF}@office",
    ]
    # A line break is a line only in the body and the notes.
    assert text(item.locator(".subject .value")) == "Our[U+000A]call"
    # Each marker is its own element, so it reads as one; the character itself is gone.
    assert item.locator(".body .invisible").count() == len(HIDDEN)
    page_text = page.locator("#proposals").text_content() or ""
    assert not [char for char in HIDDEN if char in page_text]
    assert ZWSP not in page_text and RLO not in page_text


# --- approve ------------------------------------------------------------------------


def test_one_click_approves_then_redeems(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    item.locator("button").click()
    expect(item.locator(".outcome")).to_have_text(
        f"Approved: the draft is stored as {RESULT}. Nothing was sent."
    )
    assert api.names() == ["ask", "list", "approve", "redeem"]
    [(_, approve_url, approve_headers, approve_body)] = api.of("approve")
    assert approve_url == f"{app_url}/api/proposals/{FIRST}/approve"
    assert approve_headers.get("origin") == app_url and approve_body is None
    [(_, redeem_url, redeem_headers, redeem_body)] = api.of("redeem")
    assert redeem_url == f"{app_url}/api/proposals/{FIRST}/redeem"
    assert redeem_headers.get("origin") == app_url
    assert redeem_headers.get("content-type") == "application/json"
    assert json.loads(redeem_body or "") == {"token": TOKEN}
    assert item.locator("button").is_disabled() and text(item.locator("button")) == "Approved"
    assert TOKEN not in (page.locator("html").text_content() or "")
    assert page.evaluate("window.__violations") == []


def test_a_followup_approved_says_so(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.answer = answer(proposals=[proposal(tool="create_followup")])
    api.listed = [stored(proposal(tool="create_followup"))]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    item.locator("button").click()
    expect(item.locator(".outcome")).to_have_text(f"Approved: the follow-up is stored as {RESULT}.")


@pytest.mark.parametrize("step", ["approve", "redeem"])
def test_a_refusal_is_stated_and_nothing_more_is_sent(
    context: BrowserContext, app_url: str, step: str
) -> None:
    api = Api(context, app_url)
    api.statuses[step] = 409
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    item.locator("button").click()
    expect(item.locator(".outcome")).to_have_text(NOT_HELD)
    assert item.locator("button").is_disabled()
    settle(page)
    expected = ["ask", "list", "approve"] + (["redeem"] if step == "redeem" else [])
    assert api.names() == expected


def test_a_failed_redeem_keeps_the_token_for_one_more_try(
    context: BrowserContext, app_url: str
) -> None:
    api = Api(context, app_url)
    api.redeem_statuses = [503]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    button = item.locator("button")
    button.click()
    expect(item.locator(".outcome")).to_have_text("The service is unavailable. Try again.")
    expect(button).to_have_text("Try again")
    assert button.is_enabled()
    button.click()
    expect(item.locator(".outcome")).to_have_text(
        f"Approved: the draft is stored as {RESULT}. Nothing was sent."
    )
    assert api.names() == ["ask", "list", "approve", "redeem", "redeem"]
    assert [json.loads(body or "") for *_, body in api.of("redeem")] == [{"token": TOKEN}] * 2


def test_a_failed_approve_can_be_tried_again(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.statuses["approve"] = 503
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    item.locator("button").click()
    expect(item.locator(".outcome")).to_have_text("The service is unavailable. Try again.")
    expect(item.locator("button")).to_have_text("Approve")
    assert item.locator("button").is_enabled()
    assert api.names() == ["ask", "list", "approve"]


# --- unexpected shapes render nothing -----------------------------------------------


def _without(key: str) -> dict[str, Any]:
    item = proposal()
    del item[key]
    return item


def _arguments(**changes: Any) -> dict[str, Any]:
    item = proposal()
    item["arguments"] = {**item["arguments"], **changes}
    return item


def _arguments_without(key: str) -> dict[str, Any]:
    item = proposal()
    item["arguments"] = {k: v for k, v in item["arguments"].items() if k != key}
    return item


BAD_PROPOSALS = [
    pytest.param(None, id="proposals missing"),
    pytest.param({"0": proposal()}, id="proposals not an array"),
    pytest.param([None], id="a proposal null"),
    pytest.param([proposal(pid="0123")], id="an id of another shape"),
    pytest.param([proposal(pid=FIRST.upper())], id="an id in upper case"),
    pytest.param([proposal(pid=f"{FIRST}/../x")], id="an id with a path"),
    pytest.param([proposal() | {"tool": "send_email"}], id="an unknown tool"),
    pytest.param([proposal() | {"tool": "__proto__"}], id="an inherited tool"),
    pytest.param([_without("mandate_id")], id="no mandate"),
    pytest.param([proposal() | {"arguments": ["a"]}], id="arguments an array"),
    pytest.param([_arguments(extra="hidden")], id="an argument the page does not show"),
    pytest.param([_arguments_without("body")], id="an argument missing"),
    pytest.param([_arguments(to=[])], id="no recipient"),
    pytest.param([_arguments(to=f"a@{STAFF}")], id="recipients a string"),
    pytest.param([_arguments(to=[1])], id="a recipient a number"),
    pytest.param([_arguments(body=None)], id="a body null"),
    pytest.param([_arguments(mandate_id="another")], id="arguments of another mandate"),
]


@pytest.mark.parametrize("proposals", BAD_PROPOSALS)
def test_an_answer_whose_proposals_break_the_contract_renders_nothing(
    context: BrowserContext, app_url: str, proposals: object
) -> None:
    api = Api(context, app_url)
    body = answer(proposals=proposals)
    if proposals is None:
        del body["proposals"]
    api.answer = body
    page = context.new_page()
    page.goto(app_url + "/")
    page.fill("#question", "Draft it.")
    page.click("#ask button[type=submit]")
    expect(page.locator("#status")).to_have_text("Unexpected response.")
    assert page.locator("#result").is_hidden() and page.locator("#proposals").is_hidden()
    assert api.names() == ["ask"]


BAD_LISTS = [
    pytest.param("not json", id="not json"),
    pytest.param({"0": stored(proposal())}, id="not an array"),
    pytest.param([stored(proposal(), state="approved")], id="approved"),
    pytest.param([stored(proposal(), created_at=None)], id="no time"),
    pytest.param([stored(proposal(), created_at="yesterday")], id="a time of another form"),
    pytest.param([stored(_arguments(extra="hidden"))], id="an argument the page does not show"),
    pytest.param([stored(proposal(pid="x"))], id="an id of another shape"),
]


@pytest.mark.parametrize("listed", BAD_LISTS)
def test_a_list_that_breaks_the_contract_lists_nothing(
    context: BrowserContext, app_url: str, listed: object
) -> None:
    api = Api(context, app_url)
    api.listed = listed
    page = context.new_page()
    ask(page, app_url)
    expect(page.locator("#proposals-status")).to_have_text("Unexpected response.")
    assert page.locator("#proposal-list li").count() == 0
