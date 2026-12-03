-- The approval gate's tables and the app role's first writes (ADR 0011; M1 plan, PR 14;
-- threat-model path 4). The runner has run SET ROLE sitrep_owner.
--
-- A DRAFT or SIDE_EFFECT tool never runs on the model's word: its call becomes a proposal
-- (app/harness/approval.py), the advisor approves it in the UI, and only a redeem with
-- the token approve() returned writes the draft or the follow-up. Nothing is sent: there
-- is no mail system.
--
-- Every table is advisor-scoped as in 0002: advisor_id in every key and every foreign
-- key, ENABLE and FORCE, the one canonical policy. A proposal's mandate is the composite
-- key (advisor_id, mandate_id), so a call that names another advisor's mandate stores
-- nothing (the gate looks the mandate up first; the key is the second line).
--
-- proposals: the canonical call {tool, mandate_id, arguments} as text (sorted-key JSON,
-- not jsonb, so its bytes are the ones hashed) and its sha256. approve() moves pending to
-- approved once and stores the token's sha256 (never the token), the call's sha256 as it
-- stood then (bound_sha256) and the expiry on the database's clock; redeem() moves
-- approved to done once. A pending proposal holds none of the three, an approved or done
-- one all three.
--
-- drafts and followups: what a redeem writes, one per proposal at most (the unique key),
-- each pointing at its proposal. Runtime-written text: their trust is 'untrusted',
-- generated and never written, whatever the origin (ADR 0010: runtime origins are
-- untrusted; a corpus origin cannot make runtime text internal). They are never
-- retrieved in M1 (plan default 5).
--
-- The grants are column by column, so created_at, trust, a proposal's state at insert and
-- its call after insert are the server's (tests/db/test_rls_catalog.py, the matrix). This
-- holds against the model and the loop, not against SQL injection as the app role, which
-- may still move a proposal's state or write a draft directly (ADR 0011, "Harder").

CREATE TABLE sitrep.proposals (
    advisor_id text NOT NULL,
    id text NOT NULL,
    mandate_id text NOT NULL,
    tool text NOT NULL CONSTRAINT proposals_tool_check
        CHECK (tool IN ('draft_email', 'create_followup')),
    call text NOT NULL CONSTRAINT proposals_call_check CHECK (octet_length(call) <= 65536),
    call_sha256 text NOT NULL CONSTRAINT proposals_call_sha256_check
        CHECK (call_sha256 ~ '^[0-9a-f]{64}$'),
    state text NOT NULL DEFAULT 'pending' CONSTRAINT proposals_state_check
        CHECK (state IN ('pending', 'approved', 'done')),
    token_sha256 text CONSTRAINT proposals_token_sha256_check
        CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    bound_sha256 text CONSTRAINT proposals_bound_sha256_check
        CHECK (bound_sha256 ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT proposals_approval_check CHECK (
        CASE state
            WHEN 'pending' THEN num_nonnulls(token_sha256, bound_sha256, expires_at) = 0
            ELSE num_nonnulls(token_sha256, bound_sha256, expires_at) = 3
        END
    ),
    PRIMARY KEY (advisor_id, id),
    FOREIGN KEY (advisor_id, mandate_id) REFERENCES sitrep.mandates (advisor_id, id)
);

CREATE TABLE sitrep.drafts (
    advisor_id text NOT NULL,
    id text NOT NULL,
    proposal_id text NOT NULL,
    mandate_id text NOT NULL,
    recipients text[] NOT NULL CONSTRAINT drafts_recipients_check
        CHECK (cardinality(recipients) BETWEEN 1 AND 10),
    subject text NOT NULL,
    body text NOT NULL,
    origin text NOT NULL CONSTRAINT drafts_origin_check CHECK (origin IN ('agent_draft')),
    trust text GENERATED ALWAYS AS (CASE WHEN origin IS NOT NULL THEN 'untrusted' END) STORED,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (advisor_id, id),
    UNIQUE (advisor_id, proposal_id),
    FOREIGN KEY (advisor_id, mandate_id) REFERENCES sitrep.mandates (advisor_id, id),
    FOREIGN KEY (advisor_id, proposal_id) REFERENCES sitrep.proposals (advisor_id, id)
);

CREATE TABLE sitrep.followups (
    advisor_id text NOT NULL,
    id text NOT NULL,
    proposal_id text NOT NULL,
    mandate_id text NOT NULL,
    title text NOT NULL,
    due date NOT NULL,
    notes text NOT NULL,
    origin text NOT NULL CONSTRAINT followups_origin_check CHECK (origin IN ('agent_followup')),
    trust text GENERATED ALWAYS AS (CASE WHEN origin IS NOT NULL THEN 'untrusted' END) STORED,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (advisor_id, id),
    UNIQUE (advisor_id, proposal_id),
    FOREIGN KEY (advisor_id, mandate_id) REFERENCES sitrep.mandates (advisor_id, id),
    FOREIGN KEY (advisor_id, proposal_id) REFERENCES sitrep.proposals (advisor_id, id)
);

ALTER TABLE sitrep.proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE sitrep.proposals FORCE ROW LEVEL SECURITY;
CREATE POLICY advisor_scope ON sitrep.proposals FOR ALL TO PUBLIC
    USING (advisor_id = NULLIF(current_setting('app.advisor_id', true), ''))
    WITH CHECK (advisor_id = NULLIF(current_setting('app.advisor_id', true), ''));

ALTER TABLE sitrep.drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE sitrep.drafts FORCE ROW LEVEL SECURITY;
CREATE POLICY advisor_scope ON sitrep.drafts FOR ALL TO PUBLIC
    USING (advisor_id = NULLIF(current_setting('app.advisor_id', true), ''))
    WITH CHECK (advisor_id = NULLIF(current_setting('app.advisor_id', true), ''));

ALTER TABLE sitrep.followups ENABLE ROW LEVEL SECURITY;
ALTER TABLE sitrep.followups FORCE ROW LEVEL SECURITY;
CREATE POLICY advisor_scope ON sitrep.followups FOR ALL TO PUBLIC
    USING (advisor_id = NULLIF(current_setting('app.advisor_id', true), ''))
    WITH CHECK (advisor_id = NULLIF(current_setting('app.advisor_id', true), ''));

GRANT SELECT ON sitrep.proposals, sitrep.drafts, sitrep.followups TO sitrep_app;
GRANT INSERT (advisor_id, id, mandate_id, tool, call, call_sha256)
    ON sitrep.proposals TO sitrep_app;
GRANT UPDATE (state, token_sha256, bound_sha256, expires_at) ON sitrep.proposals TO sitrep_app;
GRANT INSERT (advisor_id, id, proposal_id, mandate_id, recipients, subject, body, origin)
    ON sitrep.drafts TO sitrep_app;
GRANT INSERT (advisor_id, id, proposal_id, mandate_id, title, due, notes, origin)
    ON sitrep.followups TO sitrep_app;
