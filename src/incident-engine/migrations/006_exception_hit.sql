-- Exception runbooks: how often each rule made the engine ignore a signal, so "why was there no incident" can be answered.
-- One row per rule and workload; `sample` is the last ignored line, redacted and cut to 300 characters.

CREATE TABLE exception_hit (
    entry      text        NOT NULL,
    rule       text        NOT NULL,
    namespace  text        NOT NULL,
    workload   text        NOT NULL,
    hits       bigint      NOT NULL DEFAULT 0,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    sample     text        NOT NULL DEFAULT '',
    PRIMARY KEY (entry, rule, namespace, workload)
);
