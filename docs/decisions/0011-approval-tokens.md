# ADR 0011: Approval tokens

## Status

Accepted in outline (Timur, 2026-11-08: the M1 plan, PR 2); this text, and its additions listed in PR 2, await Fable's design read. Built: PRs 14, 15.

## Date

2026-11-08

## Context

SITREP (situation report) runs `draft_email` and `create_followup` only after the advisor approves them in the UI, with a server-issued single-use token (brief; threat-model path 4). ADR 0001's amendment left the design open. No new persistent secret beside the API key (threat model, "Assets"). The model must never mint, see or replay a token.

## Options

- **No token, a state flag:** any path that reaches the runner, a loop bug included, runs an approved call without the advisor's step.
- **Approve runs the call itself:** one step fewer, but the brief and the API contract ask for a token.
- **An HMAC-signed token:** a key to keep, and single use needs stored state anyway.
- **A JWT:** a library, algorithm confusion, and the same state.
- **An opaque random token stored as its hash:** no key; a database read yields only hashes.

## Decision

The last option, in `app/harness/approval.py` (PR 14):
- **`propose()`** stores under row-level security the advisor, the mandate (the composite foreign key `(advisor_id, mandate_id)`, so a foreign mandate stores nothing), the tool, and the canonical call `{tool, mandate_id, arguments}` as text (sorted-key JSON, not `jsonb`) with its sha256. The proposal id is random and approves nothing.
- **`approve(advisor, proposal_id)`** is reachable from the advisor's UI session only: the login and, as for redeem, an exact Origin (a missing one refused) whatever the login; a scan keeps tools, the loop and the runners from it. It moves `pending` to `approved` once, within `pending_seconds` of proposing, draws `secrets.token_urlsafe(32)`, returns it with its expiry once, and stores only the token's sha256, bound to the call's sha256, expiring after 10 minutes on the database's clock.
- **`redeem(advisor, proposal_id, token)`** refuses a token of any other shape, then runs one `UPDATE … RETURNING` in the advisor transaction, moving `approved` to `done` if the hash is equal and unexpired. Read Committed re-checks that after a concurrent redeem commits, so one wins. Redeem recomputes sha256 over the returned text, which must equal the bound hash, with tool and mandate equal to the row's; only that text runs, validated again by the registry. The handler writes only in this transaction, so a failure rolls both back and the call succeeds at most once.
- **No signing key.** Every refusal of approve or redeem is the same 409; the statement does not say which condition failed. The token travels in a request body, never a URL, and is never logged, traced or shown to the model.
- **The panel's list** (PR 15) shows pending proposals `redeem()` would accept.

```yaml
token_bytes: 32
hash: sha256
ttl_seconds: 600
single_use: true
binding: [advisor_id, proposal_id, tool, mandate_id, call_sha256]
pending_seconds: 600
```

## Consequences

- **Easier:** no key to keep; a leaked database dump replays nothing.
- **Harder:**
  - The token proves the advisor's step, not intent beyond the arguments shown: the panel (PR 15) is the real control. The gate is as strong as approve()'s unreachability, which a name scan checks.
  - It holds against the model and the loop, not against SQL injection as the app role, which may update proposal state or write drafts directly, nor against a superuser (ADR 0008).
  - Unredeemed approvals and proposals older than `pending_seconds` expire; the advisor asks again.
  - A non-constant-time comparison leaks bits of a sha256, not of the token.
- **Watch:** an effect outside the database (sending, M4) needs an outbox keyed to the proposal. M2's recipient allowlist runs at redeem too. PR 14 dropped path 4's "signed".

## Sources

- `docs/plans/m1-mvp-core.md`, PR 2 and PR 14, the API contract (2026-11-08).
- ADR 0001, "Amendment (PR 6, 2026-11-03)", and `app/harness/approval.py` at `f866a58` (2026-11-08).
- `docs/threat-model.md`, "Assets" and path 4 (2026-11-08).
- Python 3.12, `secrets` ("32 bytes (256 bits) of randomness is sufficient", as of 2015), https://docs.python.org/3.12/library/secrets.html (accessed 2026-11-08).
- PostgreSQL 17, "Transaction Isolation", Read Committed (an UPDATE re-checks its WHERE clause on the updated row version after a concurrent commit), https://www.postgresql.org/docs/17/transaction-iso.html (accessed 2026-11-08).
- M1 PR 14, as built (`app/harness/approval.py`, `db/migrations/0004_approvals.sql`): the binding to the call's sha256 is a column, `bound_sha256`, which `approve()` copies from `call_sha256` and `redeem()` compares the stored call with, so a call rewritten after approval is refused even with its `call_sha256` rewritten too (a superuser who also rewrites `bound_sha256` is not, as "Harder" says). `approve()` also refuses a call that no longer hashes to its `call_sha256`. The token is shape-checked (43 URL-safe characters), and so is the proposal id (32 hex digits), before any statement. Two concurrent redeems run the call once, tested. `docs/plans/m1-mvp-core.md`, PR 14 (2026-11-30).
- M1 PR 15 (`app/api/proposals.py`, the proposals panel; X3, proposed by the agent for Timur): a pending proposal expires after `pending_seconds`, ten minutes like the token, on the database's clock. `GET /api/proposals` lists only younger ones, pending, whose stored call `redeem()` would accept; `approve()` refuses an older one with the same 409. The panel lists only the proposals of the answer on the page. approve and redeem check the exact Origin themselves, besides the dev login. `docs/plans/m1-mvp-core.md`, PR 15 (2026-12-04).
- RFC 8725, "JSON Web Token Best Current Practices", section 2.1, "Weak Signatures and Insufficient Signature Validation" (`none`, RS256 switched to HS256), https://www.rfc-editor.org/rfc/rfc8725 (2020; accessed 2026-11-08).
