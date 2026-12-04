"""The proposals panel in a real browser (M1 PR 15; threat-model path 4; X3).

The page's four requests are answered by route interception with the JSON the plan's
contract fixes, so every shape and failure can be planted; tests/web/test_approval.py
runs the real routes. Everything a proposal carries is untrusted: its arguments are
model output, and a model that followed an injected e-mail writes them (path 1).

- **What is listed (X3):** after an answer with proposals the page asks GET
  /api/proposals, and lists those of the answer's ids that come back pending, in the
  answer's order, once each, as the list stores them (not as the answer says), and
  nothing else: no proposal of another question, tab or failed turn, and none when the
  turn stopped early. An answer without proposals asks nothing. A new question clears
  the panel, and a late list for an earlier question changes nothing.
- **What is shown:** the tool, the mandate, when it was proposed, and every stored
  argument, each framed and clipped to its field: each recipient on its own line, with
  their count; the subject and body, or the title, due date and notes; and right above
  Approve a summary of what it stores, and for whom. As text: a hostile argument creates
  no element and sends no request, with the CSP and with it bypassed. Hidden characters
  (bidi controls, zero-width, tags, variation selectors, separators, other spaces,
  controls, private-use, unassigned and surrogate code points, U+2800) are shown as
  markers such as [U+202E], in every field, and so is a space a reader cannot count;
  visible text outside ASCII is not. A body or notes keeps its line breaks, every other
  field shows a line break as a marker.
- **Approve:** one click (or a double click) sends approve, then redeem with the token,
  from the page's own origin; the token never reaches the document. A refusal (409) is
  stated and nothing more is sent. A redeem that fails otherwise keeps the token and
  tries again without a second approve; a refusal then says the earlier try may have
  stored it. Every other failure is stated.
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
    "No proposal of this answer can be listed: it expired ten minutes after it was made,"
    " was used already, or is not among the 50 most recent. Ask again to get a fresh one."
)
STOPPED_EARLY = (
    "The turn stopped early, so its proposals are not listed: no finished answer explains"
    " them. Ask again to get a fresh one."
)
NOT_HELD_AFTER_A_TRY = (
    "The approval did not hold: it expired, or the earlier try stored it already."
    " Ask again to get a fresh proposal if it was not stored."
)
UNCLEAR = (
    "Unexpected response: the proposal may be approved, but it cannot be stored from"
    " here. Ask again to get a fresh proposal."
)


def proposal(pid: str = FIRST, tool: str = "draft_email", **arguments: Any) -> dict[str, Any]:
    base = DRAFT if tool == "draft_email" else FOLLOWUP
    return {"proposal_id": pid, "tool": tool, "mandate_id": MANDATE, "arguments": base | arguments}


def stored(item: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """item as GET /api/proposals lists it."""
    return item | {"state": "pending", "created_at": CREATED} | changes


class Api:
    """Answers the page's four requests, and keeps what it sent. A name in `abort` fails
    that request at the network; with `hold_list` the list request waits in `held` until
    the test answers it; `trace` is sent as X-Trace-Id."""

    def __init__(self, context: BrowserContext, base: str) -> None:
        self.sent: list[tuple[str, str, dict[str, str], str | None]] = []
        self.answer: object = answer(proposals=[proposal()])
        self.listed: object = [stored(proposal())]
        self.statuses = {"ask": 200, "list": 200, "approve": 200, "redeem": 200}
        self.redeem_statuses: list[int] = []
        self.approved: object = {"token": TOKEN, "expires_at": "2026-12-04T09:40:01+00:00"}
        self.redeemed: object = {"state": "done", "result_id": RESULT}
        self.abort: set[str] = set()
        self.trace: str | None = None
        self.hold_list = False
        self.held: list[Route] = []
        context.route(base + "/api/ask", lambda route: self._fulfil(route, "ask", self.answer))
        context.route(base + "/api/proposals", self._list)
        context.route(
            base + "/api/proposals/*/approve",
            lambda route: self._fulfil(route, "approve", self.approved),
        )
        context.route(base + "/api/proposals/*/redeem", self._redeem)

    def _fulfil(self, route: Route, name: str, body: object, status: int | None = None) -> None:
        request = route.request
        self.sent.append((name, request.url, request.all_headers(), request.post_data))
        if name in self.abort:
            route.abort()
            return
        code = self.statuses[name] if status is None else status
        if code != 200:
            body = REFUSED if code == 409 else {"detail": "unavailable"}
        payload = body if isinstance(body, str) else json.dumps(body)
        headers = {} if self.trace is None else {"x-trace-id": self.trace}
        route.fulfill(status=code, content_type="application/json", body=payload, headers=headers)

    def _list(self, route: Route) -> None:
        if self.hold_list:
            self.sent.append(("list", route.request.url, route.request.all_headers(), None))
            self.held.append(route)
            return
        self._fulfil(route, "list", self.listed)

    def _redeem(self, route: Route) -> None:
        # In redeem_statuses, 0 fails that one redeem at the network.
        status = self.redeem_statuses.pop(0) if self.redeem_statuses else None
        if status == 0:
            self.sent.append(("redeem", route.request.url, {}, route.request.post_data))
            route.abort()
            return
        self._fulfil(route, "redeem", self.redeemed, status)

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
    item = listed_items(page, 1).nth(0)
    expect(page.locator("#proposals")).to_be_visible()
    assert text(item.locator(".tool")) == "Draft e-mail"
    assert text(item.locator(".mandate .value")) == MANDATE
    assert text(item.locator(".created .value")) == CREATED
    assert text(item.locator(".to .label")) == "To, 3 recipients"
    assert item.locator(".to .recipient").all_text_contents() == RECIPIENTS
    # Each recipient on a line of its own, as laid out (review finding T14).
    tops = [
        box["y"] for box in (r.bounding_box() for r in item.locator(".to .recipient").all()) if box
    ]
    assert len(tops) == 3 and tops == sorted(set(tops)), tops
    # Right above Approve, what approving stores, and for whom (review finding X1).
    assert text(item.locator(".summary")) == (
        f"Approve stores this draft to 3 recipients:{''.join(RECIPIENTS)}Nothing is sent."
    )
    assert item.locator(".summary .recipient").all_text_contents() == RECIPIENTS
    assert (
        item.evaluate("(li) => li.querySelector('button').previousElementSibling.className")
        == "summary"
    )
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
    assert text(item.locator(".summary")) == (
        f"Approve stores this follow-up task for mandate {MANDATE}."
    )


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


def test_the_panel_shows_the_stored_arguments_not_the_answers(
    context: BrowserContext, app_url: str
) -> None:
    # Review finding T1: the plan's "the advisor sees every stored argument". The answer
    # and the list share an id; the panel shows the list's arguments, as stored.
    api = Api(context, app_url)
    said = proposal(to=[f"said@{CANARY}"], subject=f"said {CANARY}", body=f"said {CANARY}")
    kept = proposal(to=[f"stored@{STAFF}"], subject="stored", body="stored")
    api.answer = answer(proposals=[said])
    api.listed = [stored(kept)]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert item.locator(".to .recipient").all_text_contents() == [f"stored@{STAFF}"]
    assert text(item.locator(".subject .value")) == "stored"
    assert text(item.locator(".body .value")) == "stored"
    assert CANARY not in text(page.locator("#proposals"))


@pytest.mark.parametrize("late", [200, 503])
def test_a_late_list_for_an_earlier_question_changes_nothing(
    context: BrowserContext, app_url: str, late: int
) -> None:
    # Review findings T2 and T19: the first question's list, or its failure, arrives after
    # the second question was asked; the panel belongs to the second answer, which proposed
    # nothing.
    api = Api(context, app_url)
    api.hold_list = True
    page = context.new_page()
    ask(page, app_url)
    for _ in range(100):
        if api.held:
            break
        page.wait_for_timeout(20)
    assert len(api.held) == 1, "the first answer's list was never asked"
    api.answer = answer(answer="the second answer")
    page.fill("#question", "Something else?")
    page.click("#ask button[type=submit]")
    expect(page.locator("#answer")).to_have_text("the second answer")
    body = [stored(proposal())] if late == 200 else {"detail": "database unavailable"}
    with page.expect_event("requestfinished"):
        api.held[0].fulfill(status=late, content_type="application/json", body=json.dumps(body))
    settle(page)
    assert page.locator("#proposals").is_hidden()
    assert page.locator("#proposal-list li").count() == 0
    assert text(page.locator("#proposals-status")) == ""


def test_a_proposal_named_twice_is_listed_once(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.answer = answer(proposals=[proposal(), proposal()])
    page = context.new_page()
    ask(page, app_url)
    listed_items(page, 1)


def test_only_the_pending_ones_of_two_are_listed(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.answer = answer(proposals=[proposal(FIRST), proposal(SECOND, subject="second")])
    api.listed = [stored(proposal(SECOND, subject="second"))]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert text(item.locator(".subject .value")) == "second"
    # The missing one is named as missing (review finding S9 of #54).
    assert text(page.locator("#proposals-status")) == (
        "1 of 2 proposals of this answer are listed: the others expired, were used"
        " already, or are not among the 50 most recent."
    )


def test_a_proposal_no_longer_pending_is_not_listed(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.listed = []
    page = context.new_page()
    ask(page, app_url)
    expect(page.locator("#proposals-status")).to_have_text(NONE_PENDING)
    assert page.locator("#proposal-list li").count() == 0


@pytest.mark.parametrize("stop", ["refusal", "budget", "max_turns"])
def test_proposals_of_a_turn_that_stopped_early_are_not_listed(
    context: BrowserContext, app_url: str, stop: str
) -> None:
    # Review finding X4: an early stop leaves the answer empty, so no finished answer
    # explains the proposals; the page lists none and asks for no list.
    api = Api(context, app_url)
    api.answer = answer(answer="", stop=stop, proposals=[proposal()])
    page = context.new_page()
    ask(page, app_url)
    expect(page.locator("#proposals-status")).to_have_text(STOPPED_EARLY)
    settle(page)
    assert page.locator("#proposal-list li").count() == 0
    assert api.names() == ["ask"]


def test_an_answer_without_proposals_asks_for_none(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.answer = answer()
    page = context.new_page()
    ask(page, app_url)
    settle(page)
    page.wait_for_timeout(300)
    assert api.names() == ["ask"]
    assert page.locator("#proposals").is_hidden()
    # Control (review finding T3): the same page asks for the list once an answer proposes.
    api.answer = answer(proposals=[proposal()])
    page.fill("#question", "Please draft it.")
    page.click("#ask button[type=submit]")
    listed_items(page, 1)
    assert api.names() == ["ask", "ask", "list"]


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
    # In an address every space is a marker (review finding X3).
    shown_to = [address.replace(" ", "[U+0020]") for address in hostile["arguments"]["to"]]
    assert item.locator(".to .recipient").all_text_contents() == shown_to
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
    # Review findings T4 and X3 of #54.
    "\x7f": "[U+007F]",  # delete
    "\x85": "[U+0085]",  # next line
    "\N{EM SPACE}": "[U+2003]",
    "\N{BRAILLE PATTERN BLANK}": "[U+2800]",  # a symbol that draws nothing
    chr(0x0378): "[U+0378]",  # unassigned
    chr(0xD800): "[U+D800]",  # a lone surrogate, which JSON can carry as an escape
    "\U000e0100": "[U+E0100]",  # variation selector 17
}
ZWSP = "\N{ZERO WIDTH SPACE}"
RLO = "\N{RIGHT-TO-LEFT OVERRIDE}"
# Visible text outside ASCII stays as it is: the control for every marker above.
VISIBLE = "Gr\N{LATIN SMALL LETTER U WITH DIAERESIS}ezi \N{CJK UNIFIED IDEOGRAPH-4E2D}"


def test_hidden_characters_are_shown_as_markers(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    body = f"{VISIBLE},\n" + "".join(f"<{char}>" for char in HIDDEN)
    shown_body = f"{VISIBLE},\n" + "".join(f"<{marker}>" for marker in HIDDEN.values())
    hidden = proposal(
        to=[f"fam{ZWSP}ily@{STAFF}", f"{RLO}{STAFF}@office"], subject="Our\ncall", body=body
    )
    api.answer = answer(proposals=[hidden])
    api.listed = [stored(hidden)]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert text(item.locator(".body .value")) == shown_body
    assert item.locator(".to .recipient").all_text_contents() == [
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


def test_every_field_of_a_followup_marks_hidden_characters(
    context: BrowserContext, app_url: str
) -> None:
    # Review finding T4: the title, the notes and the mandate, besides a draft's fields;
    # the notes keep their line break, the title shows it as a marker.
    api = Api(context, app_url)
    mandate = f"{MANDATE}{ZWSP}"
    hidden = {
        "proposal_id": FIRST,
        "tool": "create_followup",
        "mandate_id": mandate,
        "arguments": {
            "mandate_id": mandate,
            "title": f"Call{RLO}\nback",
            "due": "2026-12-15",
            "notes": f"Ask{ZWSP}\nabout it.",
        },
    }
    api.answer = answer(proposals=[hidden])
    api.listed = [stored(hidden)]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert text(item.locator(".mandate .value")) == f"{MANDATE}[U+200B]"
    assert text(item.locator(".title .value")) == "Call[U+202E][U+000A]back"
    assert text(item.locator(".notes .value")) == "Ask[U+200B]\nabout it."
    assert text(item.locator(".summary .target")) == f"{MANDATE}[U+200B]"


def test_spaces_a_reader_cannot_count_are_markers(context: BrowserContext, app_url: str) -> None:
    # Review finding X3: a space at the end of a line or of the text, or in a run, is a
    # marker; a single space between words is not; in an address every space is.
    api = Api(context, app_url)
    spaced = proposal(
        to=[f"family@{STAFF} ", f"a b@{STAFF}"],
        subject="Our call ",
        body="Dear family, \nwe  speak soon.",
    )
    api.answer = answer(proposals=[spaced])
    api.listed = [stored(spaced)]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert item.locator(".to .recipient").all_text_contents() == [
        f"family@{STAFF}[U+0020]",
        f"a[U+0020]b@{STAFF}",
    ]
    assert text(item.locator(".subject .value")) == "Our call[U+0020]"
    assert text(item.locator(".body .value")) == (
        "Dear family,[U+0020]\nwe[U+0020][U+0020]speak soon."
    )


def test_a_stack_of_combining_marks_is_marked_past_the_second(
    context: BrowserContext, app_url: str
) -> None:
    # Review finding X14: clipped to its field, a stack would read as one accent, so each
    # mark past the second on one letter is a marker; an ordinary accent is not.
    api = Api(context, app_url)
    stacked = "a" + chr(0x0346) * 5
    accent = "e" + chr(0x0301)
    marked = proposal(subject=f"{stacked} {accent}")
    api.answer = answer(proposals=[marked])
    api.listed = [stored(marked)]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    assert text(item.locator(".subject .value")) == (
        "a" + chr(0x0346) * 2 + "[U+0346]" * 3 + f" {accent}"
    )


def test_each_value_is_framed_and_clipped(context: BrowserContext, app_url: str) -> None:
    # Review findings X1, X2 and X13: every value sits in a frame of its own, clipped to its
    # field; a body is never a scroll box, which could hide its end.
    Api(context, app_url)
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    style = """(el) => { const s = getComputedStyle(el); return [s.borderTopStyle,
      s.overflowY, s.maxHeight]; }"""
    assert item.locator(".subject .value").evaluate(style)[0] == "solid"
    assert item.locator(".body .value").evaluate(style)[1:] == ["visible", "none"]
    for selector in (".subject", ".body", ".to .recipient", ".summary"):
        assert (
            item.locator(selector).first.evaluate("(el) => getComputedStyle(el).overflow")
            == "hidden"
        ), selector
    # The answer and the sources are clipped too (finding X15).
    for selector in ("#answer", "#citations li"):
        assert page.locator(selector).first.evaluate("(el) => getComputedStyle(el).overflow") == (
            "hidden"
        ), selector


def test_a_long_body_is_shown_whole_and_a_long_address_wraps(
    context: BrowserContext, app_url: str
) -> None:
    # Review findings T17 and X13, as behaviour: a body of 200 lines is shown whole, its
    # last line inside its own field and above the summary and Approve; an address of 240
    # characters with no break wraps, and the clipping hides none of it.
    api = Api(context, app_url)
    address = "a" * 230 + f"@{STAFF}"
    long = proposal(to=[address], body="\n".join(f"line {n}" for n in range(200)))
    api.answer = answer(proposals=[long])
    api.listed = [stored(long)]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    for selector in (".body", ".body .value"):
        assert item.locator(selector).evaluate("(el) => el.scrollHeight <= el.clientHeight + 1"), (
            f"{selector} hides part of the body"
        )
    box, button = item.locator(".body").bounding_box(), item.locator("button").bounding_box()
    assert box and button and box["height"] > 150 * 16, box  # 200 lines, not a few
    assert button["y"] > box["y"] + box["height"], (box, button)
    for recipient in item.locator(".recipient").all():
        assert recipient.evaluate(
            "(el) => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight + 1"
        ), "a recipient is clipped"
    assert item.locator(".to .recipient").all_text_contents() == [address]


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
    # Nowhere in the document: text, attributes or values (review finding T10).
    assert TOKEN not in page.content()
    assert page.evaluate("window.__violations") == []


def test_a_double_click_approves_once(context: BrowserContext, app_url: str) -> None:
    # Review finding T5: the button is disabled as the click starts.
    api = Api(context, app_url)
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    item.locator("button").dblclick()
    expect(item.locator(".outcome")).to_have_text(
        f"Approved: the draft is stored as {RESULT}. Nothing was sent."
    )
    settle(page)
    assert api.names() == ["ask", "list", "approve", "redeem"]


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


def test_a_failed_redeem_keeps_the_token_and_tries_again(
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


@pytest.mark.parametrize("failed", [503, 0], ids=["503", "no answer"])
def test_a_refusal_after_a_failed_try_says_it_may_be_stored(
    context: BrowserContext, app_url: str, failed: int
) -> None:
    # Review findings X10 and T18: the failed redeem, an error or no answer at all, may
    # have stored the draft before its answer was lost; the refusal of the next try says so.
    api = Api(context, app_url)
    api.redeem_statuses = [failed, 409]
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    item.locator("button").click()
    expect(item.locator("button")).to_have_text("Try again")
    item.locator("button").click()
    expect(item.locator(".outcome")).to_have_text(NOT_HELD_AFTER_A_TRY)
    assert item.locator("button").is_disabled()


# Review finding T6: the page's other failure branches, each stated, none storing.
FAILED_STEPS = [
    pytest.param(
        {"approved": {"token": "short"}}, UNCLEAR, "Not stored", id="approve, a bad token"
    ),
    pytest.param(
        {"redeemed": {"state": "done", "result_id": "x"}},
        "Unexpected response: it may be stored already. Ask again only if it was not.",
        "Not confirmed",
        id="redeem, a bad answer",
    ),
    pytest.param(
        {"statuses": {"approve": 500}},
        "The request failed (HTTP 500). Try again.",
        "Approve",
        id="approve, 500",
    ),
    pytest.param(
        {"statuses": {"approve": 401}}, "Not signed in. Try again.", "Approve", id="approve, 401"
    ),
    pytest.param(
        {"statuses": {"redeem": 403}},
        "The request was refused. Try again.",
        "Try again",
        id="redeem, 403",
    ),
    pytest.param(
        {"abort": {"approve"}},
        "The request failed: no answer from the server. Try again.",
        "Approve",
        id="approve, no answer",
    ),
]


@pytest.mark.parametrize(("changes", "outcome", "label"), FAILED_STEPS)
def test_each_failure_is_stated(
    context: BrowserContext, app_url: str, changes: dict[str, Any], outcome: str, label: str
) -> None:
    api = Api(context, app_url)
    for name, value in changes.items():
        if name == "statuses":
            api.statuses.update(value)
        else:
            setattr(api, name, value)
    page = context.new_page()
    ask(page, app_url)
    item = listed_items(page, 1).nth(0)
    item.locator("button").click()
    expect(item.locator(".outcome")).to_have_text(outcome)
    expect(item.locator("button")).to_have_text(label)


def test_a_failed_list_is_stated_with_its_trace_id(context: BrowserContext, app_url: str) -> None:
    api = Api(context, app_url)
    api.statuses["list"] = 503
    api.trace = "4bf92f3577b34da6a3ce929d0e0e4736"
    page = context.new_page()
    ask(page, app_url)
    expect(page.locator("#proposals-status")).to_have_text(
        f"The service is unavailable. Trace id: {api.trace}"
    )
    assert page.locator("#proposal-list li").count() == 0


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
