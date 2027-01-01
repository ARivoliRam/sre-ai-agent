-- Incident engine schema v1. Applied by engine/migrate.py under an advisory lock.

CREATE TABLE incident (
    id                  text PRIMARY KEY,
    fingerprint         text        NOT NULL,
    episode             integer     NOT NULL,
    state               text        NOT NULL,
    source_severity     text        NOT NULL,
    sev                 text        NOT NULL,
    environment         text        NOT NULL DEFAULT '',
    cluster             text        NOT NULL,
    namespace           text        NOT NULL DEFAULT '',
    workload            text        NOT NULL DEFAULT '',
    failure_family      text        NOT NULL,
    error_template      text        NOT NULL DEFAULT '',
    summary             text        NOT NULL DEFAULT '',
    first_seen          timestamptz NOT NULL,
    last_seen           timestamptz NOT NULL,
    last_unhealthy_at   timestamptz,
    recovered_at        timestamptz,
    resolved_at         timestamptz,
    closed_at           timestamptz,
    observation_count   integer     NOT NULL DEFAULT 0,
    flap_count          integer     NOT NULL DEFAULT 0,
    reopen_count        integer     NOT NULL DEFAULT 0,
    promoted            boolean     NOT NULL DEFAULT false,
    active_sources      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    affected_pods       jsonb       NOT NULL DEFAULT '[]'::jsonb,
    legacy_keys         jsonb       NOT NULL DEFAULT '[]'::jsonb,
    next_evaluation_at  timestamptz,
    last_heartbeat_at   timestamptz,
    ticket_requested_at timestamptz,
    ado_id              text,
    ado_url             text,
    ado_closed          boolean     NOT NULL DEFAULT false,
    policy_version      text        NOT NULL DEFAULT '',
    maintenance_id      text,
    owner               text,
    revision            integer     NOT NULL DEFAULT 0,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT incident_fingerprint_episode UNIQUE (fingerprint, episode)
);

CREATE INDEX incident_due ON incident (next_evaluation_at) WHERE next_evaluation_at IS NOT NULL;
CREATE INDEX incident_state_seen ON incident (state, last_seen DESC);
CREATE INDEX incident_legacy_keys ON incident USING gin (legacy_keys);

-- One row per delivered observation; (source, source_id) makes redelivery harmless.
CREATE TABLE signal (
    id          bigserial PRIMARY KEY,
    source      text        NOT NULL,
    source_id   text        NOT NULL,
    incident_id text REFERENCES incident (id) ON DELETE CASCADE,
    fingerprint text        NOT NULL,
    kind        text        NOT NULL,
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    pod         text        NOT NULL DEFAULT '',
    severity    text        NOT NULL DEFAULT '',
    payload     jsonb       NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT signal_source_id UNIQUE (source, source_id)
);

CREATE INDEX signal_incident ON signal (incident_id, observed_at);
CREATE INDEX signal_received ON signal (received_at);

-- Immutable history: state changes, severity changes and every action the engine decided on.
CREATE TABLE incident_event (
    id          bigserial PRIMARY KEY,
    incident_id text        NOT NULL REFERENCES incident (id) ON DELETE CASCADE,
    at          timestamptz NOT NULL,
    kind        text        NOT NULL,
    actor       text        NOT NULL,
    evidence    jsonb       NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX incident_event_incident ON incident_event (incident_id, id);

-- Transactional outbox: rows are written in the same transaction as the state change that caused them.
-- state: shadow (decided, never delivered) | pending | sent | failed | dead
CREATE TABLE outbox (
    id              bigserial PRIMARY KEY,
    idempotency_key text        NOT NULL UNIQUE,
    incident_id     text        NOT NULL REFERENCES incident (id) ON DELETE CASCADE,
    action          text        NOT NULL,
    payload         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    state           text        NOT NULL,
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX outbox_deliverable ON outbox (next_attempt_at) WHERE state IN ('pending', 'failed');
CREATE INDEX outbox_incident ON outbox (incident_id, id);

CREATE TABLE incident_link (
    parent_id     text NOT NULL REFERENCES incident (id) ON DELETE CASCADE,
    child_id      text NOT NULL REFERENCES incident (id) ON DELETE CASCADE,
    relation_type text NOT NULL,
    PRIMARY KEY (parent_id, child_id, relation_type)
);
