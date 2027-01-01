-- Phase 4/6: ADO delivery state, investigation gating and findings.

ALTER TABLE incident
    ADD COLUMN ado_state             text,
    ADD COLUMN last_evidence_hash    text,
    ADD COLUMN investigation_count   integer NOT NULL DEFAULT 0,
    ADD COLUMN last_investigated_at  timestamptz,
    ADD COLUMN findings              jsonb   NOT NULL DEFAULT '{}'::jsonb;

-- Small key/value store: the last mode the engine ran in, so switching to active re-runs activation once.
CREATE TABLE engine_meta (
    key        text PRIMARY KEY,
    value      text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- outbox.state additionally uses: superseded (a shadow decision replaced when the engine went active).
