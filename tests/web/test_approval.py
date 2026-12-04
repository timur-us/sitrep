"""Approval in Chromium (M1 plan, PR 15): ask for a draft, see it, approve it, see it stored.

The app is tests/web/ask_server.py with `--propose`: create_app() with the dev login on
127.0.0.1, the loaded corpus, and a scripted model that proposes ask_server.DRAFT, a
draft e-mail to the demo mandate with three recipients, one of them outside the bank, in
every ask. Everything else is real: the ask, the gate, the three proposal routes, the
dev login's checks and the page. Chromium resolves no name and reaches no address but
127.0.0.1 (tests/web/conftest.py).

- The demo advisor signs in, asks in the page, and sees the proposal in the panel, as
  stored: every one of the three recipients, the subject and the body, and the summary
  above Approve names all three. One click on Approve sends approve, then redeem, from
  the page's own origin; the page says the draft is stored, and the database holds it,
  with the stored recipients, as `untrusted`. The token is not in the document, and the
  list asked afterwards holds neither it nor the proposal. A second redeem with the same
  token, sent from the page, is refused with the one 409. No CSP violation fires and no
  request leaves the origin.
- Another advisor asks the same: the model proposes a draft to the demo advisor's
  mandate, the gate stores nothing (`unknown_mandate`), and the panel stays hidden. This
  one is a guard, and passes without the panel too (review finding T3 of #54): the first
  test is its control, where the same server's proposal is listed.

The rows the test makes are deleted afterwards, as tests/db/test_ask.py does; a `make
load` would delete them too.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from ask_server import DRAFT
from playwright.sync_api import Browser, BrowserContext, Page, expect
from psycopg import sql
from test_ask import LISTEN_FOR_VIOLATIONS, MINE, OTHER, origin, sign_in

from app.config.settings import loopback_database_url
from app.db import names
from app.db.connect import connect

SUPERUSER_URL = loopback_database_url("postgres")
QUESTION = "Please draft an e-mail to confirm our call next week."
TIMEOUT_MS = 10_000
SECOND_REDEEM = """async ([path, token]) => {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  return [response.status, await response.text()];
}"""


def table(name: str) -> sql.Identifier:
    return sql.Identifier(names.SCHEMA, name)


def proposal_ids() -> set[str]:
    with connect(SUPERUSER_URL) as su:
        rows = su.execute(sql.SQL("SELECT id FROM {}").format(table("proposals"))).fetchall()
    return {row[0] for row in rows}


@pytest.fixture
def made_rows() -> Iterator[None]:
    """Deletes the proposals the test made, and the drafts that hang off them."""
    before = proposal_ids()
    try:
        yield
    finally:
        made = sorted(proposal_ids() - before)
        with connect(SUPERUSER_URL, autocommit=True) as su:
            for name in ("drafts", "followups", "proposals"):
                column = "id" if name == "proposals" else "proposal_id"
                su.execute(
                    sql.SQL("DELETE FROM {} WHERE {} = ANY(%s)").format(
                        table(name), sql.Identifier(column)
                    ),
                    (made,),
                )


@pytest.fixture
def context(browser: Browser) -> Iterator[BrowserContext]:
    context = browser.new_context(service_workers="block")
    context.set_default_timeout(TIMEOUT_MS)
    context.add_init_script(LISTEN_FOR_VIOLATIONS)
    yield context
    context.close()


def ask_for_a_draft(page: Page, app_url: str) -> Any:
    """Follows the signed-in page's link to the advisor page and asks; the ask's response."""
    with page.expect_navigation():
        page.click('a[href="/"]')
    page.fill("#question", QUESTION)
    with page.expect_response(app_url + "/api/ask") as answered:
        page.click("#ask button[type=submit]")
    assert answered.value.status == 200, answered.value.text()[:200]
    page.wait_for_selector("#result:not([hidden])")
    return answered.value


def stored_call(proposal_id: str) -> dict[str, Any]:
    with connect(SUPERUSER_URL) as su:
        [(text,)] = su.execute(
            sql.SQL("SELECT call FROM {} WHERE id = %s").format(table("proposals")),
            (proposal_id,),
        ).fetchall()
    return json.loads(text)


@pytest.mark.usefixtures("made_rows")
def test_the_advisor_approves_a_draft_in_the_page(
    context: BrowserContext, proposal_app_url: str
) -> None:
    requests: list[str] = []
    context.on("request", lambda request: requests.append(request.url))
    page = context.new_page()
    sign_in(page, proposal_app_url, MINE)
    answered = ask_for_a_draft(page, proposal_app_url)
    [proposal] = answered.json()["proposals"]
    pid = proposal["proposal_id"]

    # The panel shows the proposal as stored, every recipient included.
    items = page.locator("#proposal-list li")
    expect(items).to_have_count(1)
    item = items.nth(0)
    call = stored_call(pid)
    assert call["arguments"] == DRAFT
    assert item.locator(".to .recipient").all_text_contents() == call["arguments"]["to"]
    assert item.locator(".summary .recipient").all_text_contents() == call["arguments"]["to"]
    assert len(call["arguments"]["to"]) == 3
    assert item.locator(".subject .value").text_content() == DRAFT["subject"]
    assert item.locator(".body .value").text_content() == DRAFT["body"]

    with (
        page.expect_response(f"{proposal_app_url}/api/proposals/{pid}/approve") as approved,
        page.expect_response(f"{proposal_app_url}/api/proposals/{pid}/redeem") as redeemed,
    ):
        item.locator("button").click()
    assert approved.value.status == 200 and redeemed.value.status == 200
    assert approved.value.request.header_value("origin") == proposal_app_url
    assert redeemed.value.request.header_value("origin") == proposal_app_url
    token = approved.value.json()["token"]
    result_id = redeemed.value.json()["result_id"]
    expect(item.locator(".outcome")).to_have_text(
        f"Approved: the draft is stored as {result_id}. Nothing was sent."
    )

    with connect(SUPERUSER_URL) as su:
        drafts = su.execute(
            sql.SQL(
                "SELECT id, mandate_id, recipients, subject, body, trust FROM {}"
                " WHERE proposal_id = %s"
            ).format(table("drafts")),
            (pid,),
        ).fetchall()
    assert drafts == [
        (result_id, DRAFT["mandate_id"], DRAFT["to"], DRAFT["subject"], DRAFT["body"], "untrusted")
    ]
    # Nowhere in the document (review finding T10), nor in the list asked afterwards.
    assert token not in page.content()
    listed = page.evaluate("async () => (await fetch('/api/proposals')).text()")
    assert pid not in listed and token not in listed

    # A second redeem with the same token, from the page itself, is refused.
    status, body = page.evaluate(SECOND_REDEEM, [f"/api/proposals/{pid}/redeem", token])
    assert (status, json.loads(body)) == (409, {"detail": "the approval does not hold"})

    assert page.evaluate("window.__violations") == []
    foreign = [url for url in requests if origin(url) != origin(proposal_app_url)]
    assert foreign == [], foreign
    assert f"{proposal_app_url}/api/proposals" in requests  # non-vacuity: the panel asked


@pytest.mark.usefixtures("made_rows")
def test_another_advisor_gets_no_proposal_for_the_demo_mandate(
    context: BrowserContext, proposal_app_url: str
) -> None:
    before = proposal_ids()
    page = context.new_page()
    sign_in(page, proposal_app_url, OTHER)
    answered = ask_for_a_draft(page, proposal_app_url)
    assert answered.json()["proposals"] == []
    assert proposal_ids() == before
    page.wait_for_timeout(300)
    assert page.locator("#proposals").is_hidden()
    assert page.locator("#proposal-list li").count() == 0
