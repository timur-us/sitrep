// The advisor page (M1 PR 11): one question to POST /api/ask, one answer with its
// sources and grounding counts; since M1 PR 15 the answer's proposals, listed as stored
// and approved in the page.
//
// Everything the response carries is untrusted: the answer is model output, and a
// source's title can come from an attacker's e-mail (threat model, path 1). It reaches
// the page through textContent only. Nothing is parsed as HTML or Markdown, the only
// elements created are list items, spans and the panel's buttons, and no link, image,
// attribute or request is ever built from it. tests/test_ui_page.py scans this file for
// the sinks that would break that rule; tests/web/test_answer.py renders hostile output
// in Chromium.
//
// The grounding counts say where a figure was found, never that it is true (PR 9).
//
// Each source shows its trust next to its kind, as the route sends it: the record's own
// column, "untrusted" for an e-mail, whose title is its sender's subject line (Timur's
// answer 2 on #35). A citation without one of the two words renders nothing.
//
// The proposals panel (M1 PR 15; X3 in the plan's amendment of 2026-12-04): after an
// answer with proposals the page asks GET /api/proposals and lists only those of the
// answer's ids that come back pending, in the answer's order, never one the answer did
// not return. A proposal's arguments are model output too. Every stored argument is shown
// as text, each recipient on its own line; a character that does not show (a control,
// format or bidi character, a tag, a variation selector, a separator, a space other than
// U+0020, a private-use, unassigned or surrogate code point) appears as a marker such as
// [U+202E], and a line break stays one only in a body or notes (threat model, path 4).
// Approve sends approve, then redeem with the token, which stays in memory between the
// two and never reaches the page. tests/web/test_proposals_panel.py plants each case.
//
// Every request leaves through send(): the app's own API, the same origin, nothing
// cached, no redirect followed. Its targets are ASK, PROPOSALS and proposalPath()'s path,
// which takes a proposal id only as 32 lower-case hex digits (tests/test_ui_page.py).
"use strict";

(() => {
  const ASK = "/api/ask";
  const PROPOSALS = "/api/proposals";
  const PROPOSAL_ID = /^[0-9a-f]{32}$/;
  const RESULT_ID = /^[0-9a-f]{32}$/;
  const TOKEN = /^[A-Za-z0-9_-]{43}$/;
  const DATE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
  const CREATED_AT =
    /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})$/;
  // One character that does not show, or changes how the text around it reads.
  const INVISIBLE =
    /^[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}\p{Zs}\p{Default_Ignorable_Code_Point}]$/u;
  const MAX_QUESTION = 2000;
  const TRACE_ID = /^[0-9a-f]{32}$/;
  const DECIMAL = /^[0-9]{1,12}(?:\.[0-9]{1,12})?$/;
  const STOPS = Object.freeze({
    end_turn: "",
    refusal: "The model declined to answer.",
    budget: "Stopped early: the token budget for this question ran out.",
    max_turns: "Stopped early: the turn limit for this question was reached.",
  });
  const KINDS = Object.freeze({ document: "document", product_sheet: "product sheet" });
  const TRUST = Object.freeze({ internal: "internal", untrusted: "untrusted" });
  const FAILURES = Object.freeze({
    401: "Not signed in.",
    403: "The request was refused.",
    422: "The question was not accepted: it needs 1 to 2000 characters.",
    429: "Too many questions in a short time. Wait a moment, then ask again.",
    503: "The service is unavailable.",
  });
  // The proposal tools: their name on the page, and their arguments besides mandate_id,
  // each with its label, in the order shown. Any other tool or argument renders nothing.
  const TOOLS = Object.freeze({
    draft_email: Object.freeze({
      name: "Draft e-mail",
      stored: "the draft",
      fields: Object.freeze({ to: "To", subject: "Subject", body: "Body" }),
    }),
    create_followup: Object.freeze({
      name: "Follow-up task",
      stored: "the follow-up",
      fields: Object.freeze({ title: "Title", due: "Due", notes: "Notes" }),
    }),
  });
  // The arguments whose line breaks are lines.
  const LINES = Object.freeze({ body: true, notes: true });
  const PANEL_FAILURES = Object.freeze({
    401: "Not signed in.",
    403: "The request was refused.",
    503: "The service is unavailable.",
  });
  const NOT_HELD =
    "The approval did not hold: the proposal expired or was used already." +
    " Ask again to get a fresh proposal.";
  const NONE_PENDING =
    "No proposal of this answer is pending: each one expires ten minutes after it was" +
    " made. Ask again to get a fresh one.";

  const byId = (id) => document.getElementById(id);
  let latest = 0;

  // The one request the page sends: to the app's own API, with the cookie, never cached,
  // no redirect followed. The default mode: Chromium sends a same-origin POST with the
  // page's real Origin, which the Origin check of every non-GET route requires, even under
  // the app's Referrer-Policy: no-referrer, where a form sends "null". Measured in
  // tests/web/test_answer.py (in same-origin mode too, M1 PR 11's mutant run).
  function send(target, method, body) {
    const init = {
      method,
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    };
    if (body !== undefined) {
      init.headers = { "Content-Type": "application/json", Accept: "application/json" };
      init.body = JSON.stringify(body);
    }
    return fetch(target, init);
  }

  // A proposal's approve or redeem path: the id only as 32 lower-case hex digits.
  function proposalPath(id, action) {
    const verb = action === "redeem" ? "redeem" : "approve";
    return PROPOSAL_ID.test(id) ? `${PROPOSALS}/${id}/${verb}` : PROPOSALS;
  }

  async function readJson(response) {
    try {
      return await response.json();
    } catch {
      return null;
    }
  }

  function isCount(value) {
    return Number.isSafeInteger(value) && value >= 0;
  }

  function isObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function cost(value) {
    if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
      return value;
    }
    if (typeof value === "string" && DECIMAL.test(value)) {
      return Number(value);
    }
    return null;
  }

  function isCitation(item) {
    return (
      item !== null &&
      typeof item === "object" &&
      typeof item.record_id === "string" &&
      typeof item.title === "string" &&
      typeof item.kind === "string" &&
      typeof item.trust === "string" &&
      Object.hasOwn(TRUST, item.trust)
    );
  }

  function isArgument(key, value) {
    if (key === "to") {
      return (
        Array.isArray(value) &&
        value.length > 0 &&
        value.every((address) => typeof address === "string")
      );
    }
    if (key === "due") {
      return typeof value === "string" && DATE.test(value);
    }
    return typeof value === "string";
  }

  // A proposal as the contract fixes it, with exactly its tool's arguments, so every
  // argument that would run is one the page shows.
  function isProposal(item) {
    if (!isObject(item)) {
      return false;
    }
    if (typeof item.proposal_id !== "string" || !PROPOSAL_ID.test(item.proposal_id)) {
      return false;
    }
    if (typeof item.tool !== "string" || !Object.hasOwn(TOOLS, item.tool)) {
      return false;
    }
    const args = item.arguments;
    if (typeof item.mandate_id !== "string" || !isObject(args)) {
      return false;
    }
    const fields = TOOLS[item.tool].fields;
    const keys = Object.keys(args);
    return (
      keys.length === Object.keys(fields).length + 1 &&
      args.mandate_id === item.mandate_id &&
      keys.every(
        (key) => key === "mandate_id" || (Object.hasOwn(fields, key) && isArgument(key, args[key])),
      )
    );
  }

  // A proposal as GET /api/proposals lists it: pending, with its time.
  function isListed(item) {
    return (
      isProposal(item) &&
      item.state === "pending" &&
      typeof item.created_at === "string" &&
      CREATED_AT.test(item.created_at)
    );
  }

  // The plan's contract ("The API contract"); anything else renders nothing.
  function isAnswer(data) {
    if (data === null || typeof data !== "object") {
      return false;
    }
    const grounding = data.grounding;
    const usage = data.usage;
    return (
      typeof data.answer === "string" &&
      Array.isArray(data.citations) &&
      data.citations.every(isCitation) &&
      grounding !== null &&
      typeof grounding === "object" &&
      isCount(grounding.figures) &&
      isCount(grounding.unmatched) &&
      isCount(grounding.unknown_citations) &&
      grounding.unmatched <= grounding.figures &&
      Array.isArray(data.proposals) &&
      data.proposals.every(isProposal) &&
      usage !== null &&
      typeof usage === "object" &&
      isCount(usage.input_tokens) &&
      isCount(usage.output_tokens) &&
      cost(data.cost_usd) !== null &&
      typeof data.stop === "string" &&
      Object.hasOwn(STOPS, data.stop) &&
      typeof data.trace_id === "string" &&
      TRACE_ID.test(data.trace_id)
    );
  }

  function figures(grounding) {
    const total = grounding.figures;
    if (total === 0) {
      return "The answer has no figures.";
    }
    const found = total - grounding.unmatched;
    return `${found} of ${total} ${total === 1 ? "figure" : "figures"} found in the sources.`;
  }

  function unknown(grounding) {
    const count = grounding.unknown_citations;
    if (count === 0) {
      return "";
    }
    return count === 1
      ? "1 cited id is not among the sources."
      : `${count} cited ids are not among the sources.`;
  }

  function span(className, value) {
    const element = document.createElement("span");
    element.className = className;
    element.textContent = value;
    return element;
  }

  function citation(item) {
    const entry = document.createElement("li");
    entry.append(
      span("title", item.title),
      span("kind", Object.hasOwn(KINDS, item.kind) ? KINDS[item.kind] : item.kind),
      span("trust", TRUST[item.trust]),
      span("record", item.record_id),
    );
    return entry;
  }

  // One character that does not show, as a marker such as [U+202E].
  function marker(character) {
    const code = character.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
    return span("invisible", `[U+${code}]`);
  }

  // text in a span of className: each character as written, except one that does not
  // show, which becomes a marker; a line break stays one only where lines is true.
  function visible(className, text, lines) {
    const holder = span(className, "");
    let run = "";
    for (const character of text) {
      if (character === " " || (lines && character === "\n") || !INVISIBLE.test(character)) {
        run += character;
      } else {
        holder.append(run, marker(character));
        run = "";
      }
    }
    holder.append(run);
    return holder;
  }

  function field(name, label, value) {
    const element = span(`field ${name}`, "");
    element.append(span("label", label), value);
    return element;
  }

  function recipients(addresses) {
    const holder = span("value", "");
    holder.append(...addresses.map((address) => visible("recipient", address, false)));
    return holder;
  }

  function withTrace(message, response) {
    const trace = response ? response.headers.get("x-trace-id") : null;
    return trace !== null && TRACE_ID.test(trace) ? `${message} Trace id: ${trace}` : message;
  }

  function failure(response) {
    const status = response.status;
    return Object.hasOwn(PANEL_FAILURES, status)
      ? PANEL_FAILURES[status]
      : `The request failed (HTTP ${status}).`;
  }

  // One click: approve, then redeem with the token. The token stays in this closure and
  // never reaches the page; a redeem that fails for another reason than a refusal keeps it
  // for one more try, and a refusal (409) ends it.
  function approver(item, button, outcome) {
    let token = null;
    const stop = (message, label) => {
      outcome.textContent = message;
      button.textContent = label;
      button.disabled = true;
    };
    const again = (message, response) => {
      outcome.textContent = withTrace(`${message} Try again.`, response);
      button.textContent = token === null ? "Approve" : "Try again";
      button.disabled = false;
    };
    return async () => {
      button.disabled = true;
      outcome.textContent = "Approving...";
      let response = null;
      try {
        if (token === null) {
          response = await send(proposalPath(item.proposal_id, "approve"), "POST");
          if (response.status === 409) {
            stop(NOT_HELD, "Not approved");
            return;
          }
          if (!response.ok) {
            again(failure(response), response);
            return;
          }
          const approved = await readJson(response);
          if (!isObject(approved) || typeof approved.token !== "string" || !TOKEN.test(approved.token)) {
            stop(withTrace("Unexpected response.", response), "Not approved");
            return;
          }
          token = approved.token;
        }
        response = await send(proposalPath(item.proposal_id, "redeem"), "POST", { token });
        if (response.status === 409) {
          token = null;
          stop(NOT_HELD, "Not approved");
          return;
        }
        if (!response.ok) {
          again(failure(response), response);
          return;
        }
        const done = await readJson(response);
        token = null;
        if (!isObject(done) || done.state !== "done" || typeof done.result_id !== "string" || !RESULT_ID.test(done.result_id)) {
          stop(withTrace("Unexpected response.", response), "Approved");
          return;
        }
        const tail = item.tool === "draft_email" ? " Nothing was sent." : "";
        stop(`Approved: ${TOOLS[item.tool].stored} is stored as ${done.result_id}.${tail}`, "Approved");
      } catch {
        again("The request failed: no answer from the server.", response);
      }
    };
  }

  function proposalItem(item) {
    const tool = TOOLS[item.tool];
    const args = item.arguments;
    const entry = document.createElement("li");
    entry.className = "proposal";
    const parts = [
      span("tool", tool.name),
      field("mandate", "Mandate", visible("value", item.mandate_id, false)),
      field("created", "Proposed at", visible("value", item.created_at, false)),
    ];
    for (const key of Object.keys(tool.fields)) {
      if (key === "to") {
        const count = args.to.length;
        const label = `To, ${count} ${count === 1 ? "recipient" : "recipients"}`;
        parts.push(field("to", label, recipients(args.to)));
      } else {
        const value = visible("value", args[key], Object.hasOwn(LINES, key));
        parts.push(field(key, tool.fields[key], value));
      }
    }
    const button = document.createElement("button");
    button.type = "button";
    button.className = "approve";
    button.textContent = "Approve";
    const outcome = span("outcome", "");
    button.addEventListener("click", approver(item, button, outcome));
    entry.append(...parts, button, outcome);
    return entry;
  }

  // The answer's proposals, as GET /api/proposals lists them: only those of ids, in their
  // order, and only while they are pending.
  async function listProposals(ids, mine) {
    const status = byId("proposals-status");
    byId("proposals").hidden = false;
    status.textContent = "Loading the proposals of this answer...";
    let response = null;
    try {
      response = await send(PROPOSALS, "GET");
      if (mine !== latest) {
        return;
      }
      if (!response.ok) {
        status.textContent = withTrace(failure(response), response);
        return;
      }
      const data = await readJson(response);
      if (mine !== latest) {
        return;
      }
      if (!Array.isArray(data) || !data.every(isListed)) {
        status.textContent = withTrace("Unexpected response.", response);
        return;
      }
      const wanted = ids.filter((id, index) => ids.indexOf(id) === index);
      const pending = wanted
        .map((id) => data.find((entry) => entry.proposal_id === id))
        .filter((entry) => entry !== undefined);
      byId("proposal-list").replaceChildren(...pending.map(proposalItem));
      status.textContent = pending.length === 0 ? NONE_PENDING : "";
    } catch {
      if (mine === latest) {
        status.textContent = withTrace("The request failed: no answer from the server.", response);
      }
    }
  }

  function clear() {
    byId("result").hidden = true;
    byId("status").textContent = "";
    byId("answer").textContent = "";
    byId("stop").textContent = "";
    byId("stop").hidden = true;
    byId("citations").replaceChildren();
    byId("figures").textContent = "";
    byId("unknown").textContent = "";
    byId("trace").textContent = "";
    byId("cost").textContent = "";
    byId("tokens").textContent = "";
    byId("proposals").hidden = true;
    byId("proposals-status").textContent = "";
    byId("proposal-list").replaceChildren();
  }

  function fail(message, response) {
    byId("status").textContent = withTrace(message, response);
  }

  function show(data) {
    byId("answer").textContent = data.answer;
    const reason = STOPS[data.stop];
    byId("stop").textContent = reason;
    byId("stop").hidden = reason === "";
    byId("citations").replaceChildren(...data.citations.map(citation));
    byId("figures").textContent = figures(data.grounding);
    byId("unknown").textContent = unknown(data.grounding);
    byId("trace").textContent = data.trace_id;
    byId("cost").textContent = `USD ${cost(data.cost_usd).toFixed(4)}`;
    byId("tokens").textContent =
      `${data.usage.input_tokens} in, ${data.usage.output_tokens} out`;
    byId("result").hidden = false;
  }

  async function submit(event) {
    event.preventDefault();
    const question = byId("question").value.trim();
    // A new submit supersedes any request still pending: its response is dropped.
    const mine = ++latest;
    const button = byId("ask").querySelector("button");
    clear();
    if (question.length === 0 || question.length > MAX_QUESTION) {
      byId("status").textContent =
        question.length === 0
          ? "Ask a question first."
          : `The question is too long: at most ${MAX_QUESTION} characters.`;
      button.disabled = false;
      button.textContent = "Ask";
      return;
    }
    button.disabled = true;
    button.textContent = "Asking...";
    let response = null;
    try {
      response = await send(ASK, "POST", { question });
      if (mine !== latest) {
        return;
      }
      if (!response.ok) {
        const status = response.status;
        const known = Object.hasOwn(FAILURES, status);
        fail(known ? FAILURES[status] : `The request failed (HTTP ${status}).`, response);
        return;
      }
      const data = await readJson(response);
      if (mine !== latest) {
        return;
      }
      if (!isAnswer(data)) {
        fail("Unexpected response.", response);
        return;
      }
      byId("status").textContent = "";
      show(data);
      if (data.proposals.length > 0) {
        listProposals(
          data.proposals.map((item) => item.proposal_id),
          mine,
        );
      }
    } catch {
      if (mine === latest) {
        fail("The request failed: no answer from the server.", response);
      }
    } finally {
      if (mine === latest) {
        button.disabled = false;
        button.textContent = "Ask";
      }
    }
  }

  function start() {
    byId("ask").addEventListener("submit", submit);
    // Ctrl+Enter or Cmd+Enter in the box asks, as the button does.
    byId("question").addEventListener("keydown", (event) => {
      if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        byId("ask").requestSubmit();
      }
    });
  }

  start();
})();
