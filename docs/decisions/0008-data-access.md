# ADR 0008: Data access: psycopg 3, SQL migrations, three roles

## Status

Accepted (Timur, 2026-10-28, M0 plan; amended in M0 PRs 5a and 5b, and M1 PRs 3, 7 and 14).

## Date

2026-10-30

## Context

SITREP (situation report) keeps every advisor's mandates in one PostgreSQL database. Threat-model path 2 and CLAUDE.md rule 8 put the advisor boundary there: an app role that owns nothing, no BYPASSRLS, FORCE ROW LEVEL SECURITY, the advisor id per transaction from the verified login. Locally trust auth; Azure (M3) Entra-only.

## Options

- **SQLAlchemy with Alembic.** It hides the SQL that grants, policies and `set_config` need: a second layer to audit.
- **asyncpg.** Its URL parser is not libpq's: a loopback check could disagree with the connection.
- **psycopg 3, numbered SQL files, a short runner.** Server-side binding, libpq's own parser, `psycopg_pool` with check callbacks.

## Decision

The third option.

- **Driver:** `psycopg[binary]` 3.3.6, bundling libpq 18. Only `app/db/connect.py` opens connections.
- **URLs**, parsed by libpq's `conninfo_to_dict`: exactly `user`, `host` (`127.0.0.1`, one host), `port` and `dbname`, all required, nothing else. `SITREP_DATABASE_URL` logs in as the app role, `SITREP_MIGRATION_DATABASE_URL` as the migrator, both to `sitrep`; the bare names are ignored. Values are never echoed.
- **`connect()`** refuses while any `PG*` variable is set (libpq would fill or override parameters from them), takes no connection parameter as a keyword, and pins `hostaddr` and `options`.
- **Roles** (`db/init/00-roles.sql`, every attribute written out):
  - `sitrep_owner`: NOLOGIN; owns the database, the schemas and everything in them;
  - `sitrep_migrator`: LOGIN; holds the owner `WITH INHERIT FALSE`, so it acts as the owner only after `SET ROLE`;
  - `sitrep_app`: LOGIN; no attributes, no memberships, owns nothing, CONNECT on `sitrep` only.

  The superuser creates `vector` (not trusted) and owns `public`. PUBLIC loses CONNECT on `postgres` and `template1`, and the large-object creators. The owner's future functions and types are not PUBLIC (default privileges; table row types aside, which open no rows).
- **Migrations:** numbered SQL files, forward only. The runner refuses any login but the migrator and records sha256, `session_user` and `current_user` per file. A changed or missing applied file stops the run before any DDL. New files run in one transaction, under a lock; a file that ends it, or changes role or `search_path`, is refused unrecorded (detected, not prevented).
- **Row-level security:** ENABLE and FORCE everywhere, one policy on `NULLIF(current_setting('app.advisor_id', true), '')`; `advisor_id` in every key and unique index (no referential-integrity channel); app role `SELECT`, plus approval writes (ADR 0011). `product_sheets` is global: ADR 0010. The advisor: `set_config('app.advisor_id', %s, true)` in a real `BEGIN`, the bindable `SET LOCAL`.
- **Pool:** `psycopg-pool` 3.3.3, lazy, on `connect()`'s connection class; a guard at connect and checkout closes any session but the clean app role.
- **Identity:** `advisor_transaction()` takes only a `VerifiedAdvisor`, issued by `app/auth/`; the loader writes through `owner_advisor_scope()` (ADR 0010). No signed advisor context (Timur, 2026-10-28): a forged `set_config` is a documented residual risk.
- **Local port:** 55432, not 5432, where a native PostgreSQL may answer (Timur, 2026-10-30).

## Consequences

- **Easier:** readable SQL, checked by `tests/db/` as each role; each migration hashed and attributed.
- **Harder:** hand-written SQL, our own runner, no down migrations. Trust auth lets any local process connect as any role, the superuser too.
- **Watch:**
  - injected SQL could still call `set_config` mid-transaction (USERSET; threat model);
  - a self-`ALTER ROLE` makes the guard refuse all connections: an outage;
  - M3's Entra token must reach `connect()` as an allowed option, not in the URL;
  - Azure has pgvector 0.8.2, here 0.8.7;
  - pip-audit misses CVEs in psycopg-binary's bundled libpq and OpenSSL: its bumps are security updates.

## Sources

- `docs/plans/m0-foundation.md`, "Defaults", "Postgres and RLS", PR 5a and PR 5b (2026-10-28).
- `docs/threat-model.md`, path 2 (2026-10-27).
- PostgreSQL 17 documentation, `GRANT` (membership options `INHERIT` and `SET`) and libpq's environment variables, https://www.postgresql.org/docs/17/. The behaviour relied on here is measured in `tests/db/` on `pgvector/pgvector:0.8.7-pg17-bookworm` (PostgreSQL 17.11) with psycopg 3.3.6 and libpq 18 (2026-10-30).
- psycopg 3.3.6 on PyPI, uploaded 2026-09-18, https://pypi.org/project/psycopg/ (lock resolved 2026-10-30).
- psycopg-pool 3.3.3 on PyPI, uploaded 2026-09-22, https://pypi.org/project/psycopg-pool/ (locked 2026-10-31); its `pool.py` read for how `connection_class`, `configure` and `check` are called.
- Timur's answer 1 to the PR 7 questions (the `SITREP_` prefix for both URLs), `docs/plans/m0-foundation.md`, amendment recorded in PR 9 (2026-11-08); built in M1 PR 3, `docs/plans/m1-mvp-core.md` (2026-11-08).
- The loader and `product_sheets`: `docs/decisions/0010-loader-and-trust.md` and `docs/plans/m1-mvp-core.md`, PR 7 and question 2; built in M1 PR 7 (2026-11-09).
- M1 PR 14: the app role's first writes, the approval gate's (ADR 0011), column by column: INSERT of a proposal's `advisor_id`, `id`, `mandate_id`, `tool`, `call` and `call_sha256`, UPDATE of its `state`, `token_sha256`, `bound_sha256` and `expires_at`, and INSERT of a draft's or follow-up's columns but `trust` and `created_at`; no DELETE anywhere. `proposals`, `drafts` and `followups` are advisor-scoped like the rest (ENABLE, FORCE, the canonical policy, `advisor_id` in every key), and the loader deletes them before the mandates they hang off. `tests/db/test_rls_catalog.py` pins the grant matrix (2026-11-30).
